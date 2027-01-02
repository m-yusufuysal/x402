import crypto from "node:crypto";
import { dirname, join } from "node:path";
import express, { type Express, type NextFunction, type Request, type Response } from "express";
import { verifyTypedData, type Hex } from "viem";
import { paymentMiddleware } from "x402-express";
import { createAttestationSigner } from "./attestation.js";
import { renderStandaloneEnforcerModule } from "./policy-enforcer.js";
import {
  getAcceptedMultiChainDepositMatrix,
  getAcceptedSolanaDepositEntry,
  verifyMultiChainEvmDepositTx,
  verifySolanaDepositTx,
  verifySolanaPayerOwnershipSignature,
  SUPPORTED_DEPOSIT_TOKENS,
  type SupportedDepositAsset,
} from "./multichain-deposit.js";
import {
  getAcceptedTronDepositEntry,
  normalizeTronTxHash,
  verifyTronPayerOwnershipSignature,
  verifyTronTrc20UsdtDepositTx,
  TRON_USDT_TRC20_CONTRACT,
} from "./tron-deposit.js";
import {
  PAYAI_SECONDARY_CAIP2_LIST,
  buildPayAiMultiChainAccepts,
  buildPayAiRequirementForNetwork,
  createPayAiFacilitatorClient,
  computePayAiInFlightKey,
  parsePayAiPaymentHeader,
  type PayAiFacilitatorClient,
} from "./payai-facilitator.js";
import {
  AlertSubscriptionStore,
  renderVerifyReceiptPageHtml,
  verifyReceiptInput,
  type AlertSubscriptionTierId,
} from "./alert-subscriptions.js";
import {
  CreemFulfillmentStore,
  createCreemWebhookHandler,
  resolveCreemWebhookSecret,
} from "./creem-webhook.js";
import {
  LatencyTracker,
  buildReliabilityProofReport,
  renderStatusPageHtml,
} from "./status-surface.js";
import {
  CardCheckoutManager,
  createCardCheckoutRouter,
  isCreemCheckoutEnabled,
  renderCreemCheckoutButtonsHtml,
  resolveCardCheckoutConfig,
} from "./card-checkout.js";
import { OracleCache, RecentFeedStore } from "./cache.js";
import {
  CATALOG_PAID_ENDPOINT_COUNT,
  CATALOG_PRICE_RANGE,
  CATALOG_PROTOCOL,
  CATALOG_REMOTE_MCP_TOOL_COUNT,
  CATALOG_VERSION,
} from "./catalog.js";
import {
  EVM_CHAIN_CONFIGS,
  SUPPORTED_EVM_CHAINS,
  SUPPORTED_EVM_MAINNETS,
  normalizeEvmChain,
} from "./evm-chains.js";
import { RAVEN_LOGO_PNG } from "./logo-data.js";
import { SIPITENO_LOGO_PNG } from "./sipiteno-logo-data.js";
import { assertPinnedPayTo, resolveSolanaPayTo, resolveTronPayTo } from "./payto-pin.js";
import { bazaarMetaForPath } from "./bazaar-metadata.js";
import { renderAuditMcpHtml, renderBrandWatchHtml, renderTelegramHtml, renderXHtml } from "./growth-pages.js";
import { buildInboundReplyText, parseInboundCheckRequest, verifyInboundSecret } from "./inbound.js";
import {
  buildSellerScorecard,
  fetchSellerPayments,
  renderSellerPageHtml,
  renderVerifiedPageHtml,
} from "./seller-verified.js";
import {
  bridgePaymentSignatureToV1,
  bridgeXPaymentIfV2,
  buildPaymentDiagnostics,
} from "./x402-payment-bridge.js";
import {
  BASEGUARD_CREDIT_PLANS,
  DEFAULT_SPEND_SAFETY_METADATA,
  PrepaidCreditStore,
  buildCreditAccountSummary,
  buildCreditQuoteSummary,
  hashApiKey,
  parseUsdToMicroUsd,
  renderAgentAllowlistSnippetsHtml,
  verifyBaseUsdcDepositTx,
  verifyPayerOwnershipSignature,
  verifyReferralClaimSignature,
} from "./credits.js";
import {
  KeylessQuotaStore,
  buildKeylessExhaustedPayload,
  buildPaidOnlyKeylessHint,
  formatKeylessJsonBody,
  isKeylessAllowlisted,
  type KeylessConfig,
  type KeylessQuotaResult,
} from "./keyless.js";
import {
  API_CATALOG_CONTENT_TYPE,
  API_CATALOG_PATH,
  buildApiCatalog,
  buildApiCatalogLinkHeader,
} from "./api-catalog.js";
import {
  createScoreLedger,
  renderLedgerPageHtml,
  type ScoreLedgerVerdict,
} from "./ledger.js";
import { runOutcomeLabeling, startOutcomeLabelerScheduler } from "./outcome-labeler.js";
import {
  renderPrivacyPolicyHtml,
  renderRefundPolicyHtml,
  renderSupportPageHtml,
  renderTermsOfServiceHtml,
} from "./legal-pages.js";
import { REPORT_TIERS, renderReportHtml, reportSignMessage, type ReportTierId } from "./report-page.js";
import { renderSpecHtml, renderVerifyHtml, verifyAnyInput } from "./verify-spec-pages.js";
import { renderPartnersHtml } from "./partners-page.js";
import {
  CanaryWatchStore,
  evaluateDelegation,
  renderAlertsHtml,
  renderCalibrationHtml,
  renderDelegationHtml,
  renderPassportHtml,
  renderProofHtml,
} from "./verification-layer.js";
import {
  MCP_SECURITY_EVAL_ATOMIC_USDC,
  MCP_SECURITY_EVAL_PATH,
  MCP_SECURITY_EVAL_PRICE_USD,
  McpEvalRequestSchema,
  runMcpSecurityEval,
} from "./mcp-eval.js";
import {
  LIST_REQUESTED_SERVICES_PATH,
  REQUEST_SERVICE_PATH,
  SERVICE_REQUESTS_PAGE_PATH,
  ServiceRequestInputSchema,
  ServiceRequestStore,
  renderServiceRequestsPageHtml,
} from "./service-requests.js";
import {
  ACTION_GATE_DESCRIPTION,
  ACTION_GATE_PATH,
  ACTION_GATE_PRICE_USD,
  ActionGateRequestSchema,
  CHAT_COMPLETIONS_DESCRIPTION,
  CHAT_COMPLETIONS_PATH,
  CHAT_COMPLETIONS_PRICE_USD,
  ChatCompletionsRequestSchema,
  INSPECT_GET_DESCRIPTION,
  INSPECT_GET_PATH,
  INSPECT_GET_PRICE_USD,
  MULTICHAIN_RPC_DESCRIPTION,
  MULTICHAIN_RPC_PATH,
  MULTICHAIN_RPC_PRICE_USD,
  MultiChainRpcRequestSchema,
  buildPublicChainsDirectory,
  fetchPublicSpotPrice,
  runAgentActionGate,
  runMultiChainRpcPassthrough,
  runOpenAiChatCompletions,
} from "./competitor-suite.js";
import {
  COMPANY_INTEL_DESCRIPTION,
  COMPANY_INTEL_PATH,
  COMPANY_INTEL_PRICE_USD,
  CompanyIntelRequestSchema,
  DEEP_RESEARCH_DESCRIPTION,
  DEEP_RESEARCH_PATH,
  DEEP_RESEARCH_PRICE_USD,
  DeepResearchRequestSchema,
  DOMAIN_INTEL_DESCRIPTION,
  DOMAIN_INTEL_PATH,
  DOMAIN_INTEL_PRICE_USD,
  DomainIntelRequestSchema,
  FULL_DUE_DILIGENCE_DESCRIPTION,
  FULL_DUE_DILIGENCE_PATH,
  FULL_DUE_DILIGENCE_PRICE_USD,
  FullDueDiligenceRequestSchema,
  SCRAPE_STRUCTURED_DESCRIPTION,
  SCRAPE_STRUCTURED_PATH,
  SCRAPE_STRUCTURED_PRICE_USD,
  ScrapeStructuredRequestSchema,
  runCompanyIntel,
  runDeepResearch,
  runDomainIntel,
  runFullDueDiligence,
  runScrapeStructured,
} from "./general-agent-services.js";
import {
  PRE_TRADE_BUNDLE_ATOMIC_USDC,
  PRE_TRADE_BUNDLE_PATH,
  PRE_TRADE_BUNDLE_PRICE_USD,
  PreTradeBundleRequestSchema,
  runPreTradeBundle,
} from "./pre-trade-bundle.js";
import {
  PERP_LIQUIDATION_RADAR_ATOMIC_USDC,
  PERP_LIQUIDATION_RADAR_PATH,
  PERP_LIQUIDATION_RADAR_PRICE_USD,
  POLYMARKET_ARB_DETECTOR_ATOMIC_USDC,
  POLYMARKET_ARB_DETECTOR_PATH,
  POLYMARKET_ARB_DETECTOR_PRICE_USD,
  PerpLiquidationRadarRequestSchema,
  PolymarketArbDetectorRequestSchema,
  runPerpLiquidationRadar,
  runPolymarketArbDetector,
} from "./p1-alpha-services.js";
import {
  CRYPTO_CATALYST_SIGNAL_ATOMIC_USDC,
  CRYPTO_CATALYST_SIGNAL_PATH,
  CRYPTO_CATALYST_SIGNAL_PRICE_USD,
  CryptoCatalystSignalRequestSchema,
  MEV_SLIPPAGE_SIMULATOR_ATOMIC_USDC,
  MEV_SLIPPAGE_SIMULATOR_PATH,
  MEV_SLIPPAGE_SIMULATOR_PRICE_USD,
  MevSlippageSimulatorRequestSchema,
  SIGNED_COMPLIANCE_CERTIFICATE_ATOMIC_USDC,
  SIGNED_COMPLIANCE_CERTIFICATE_PATH,
  SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD,
  SignedComplianceCertificateRequestSchema,
  SIGNED_PRICE_ATTESTATION_ATOMIC_USDC,
  SIGNED_PRICE_ATTESTATION_PATH,
  SIGNED_PRICE_ATTESTATION_PRICE_USD,
  SignedPriceAttestationRequestSchema,
  SMART_MONEY_PNL_ATOMIC_USDC,
  SMART_MONEY_PNL_PATH,
  SMART_MONEY_PNL_PRICE_USD,
  SmartMoneyPnlRequestSchema,
  runCryptoCatalystSignal,
  runMevSlippageSimulator,
  runSignedComplianceCertificate,
  runSignedPriceAttestation,
  runSmartMoneyPnl,
} from "./p2-enterprise-services.js";
import { registerWebhookEngine, type WebhookStore } from "./webhooks.js";
import { SharedRedeemedTxStore, resolvePersistentFilePath } from "./storage.js";
import {
  AgentWallStore,
  WALL_RESERVATION_CLOCK_SKEW_MS,
  WallLogoStore,
  parseWallLogoUpload,
  wallRectForIndexes,
  buildWallJson,
  buildWallLlmsSection,
  formatExactUsd,
  parseTipMicroUsd,
  renderWallHtml,
  buildWallPaymentRails,
  parseWallPaymentRail,
  validateWallClaimInput,
  WALL_FOUNDING_LIMIT,
  WALL_TOTAL_TILES,
  buildWallReadmeBadgeMarkdown,
  buildWallShareOnXUrl,
  extractWallTxHash,
  isFoundingTileIndex,
  renderWallBadgeSvg,
  validateWallTipInput,
  wallAmountAccepted,
  wallPriceMicroUsdForSoldCount,
} from "./agent-wall.js";
import {
  SPOTLIGHT_RESERVATION_CLOCK_SKEW_MS,
  SpotlightStore,
  buildSpotlightJson,
  buildSpotlightLlmsSection,
  renderSpotlightHtml,
  validateSpotlightInput,
} from "./spotlight.js";
import type { PaymentLedger } from "./payment-ledger.js";
import {
  LLM_CHAT_DESCRIPTION,
  LLM_CHAT_INPUT_SCHEMA,
  LLM_CHAT_PATH,
  LLM_CHAT_PRICE_USD,
  LlmChatRequestSchema,
  listOpenAiCompatibleModels,
  runLlmChat,
} from "./llm-router.js";
import {
  AI_CLASSIFY_PATH,
  AI_IMAGE_PATH,
  AI_KEYWORDS_PATH,
  AI_OUTLINE_PATH,
  AI_REWRITE_PATH,
  AI_SENTIMENT_PATH,
  AI_SUMMARIZE_PATH,
  AiClassifyRequestSchema,
  AiImageRequestSchema,
  AiKeywordsRequestSchema,
  AiOutlineRequestSchema,
  AiRewriteRequestSchema,
  AiSentimentRequestSchema,
  AiSummarizeRequestSchema,
  BASE64_PATH,
  Base64RequestSchema,
  ECHO_PATH,
  HASH_PATH,
  HashRequestSchema,
  IP_PATH,
  KECCAK_PATH,
  PING_PATH,
  RANDOM_PATH,
  SLUG_PATH,
  SOLANA_NEWPAIRS_ALPHA_PATH,
  SOLANA_RPC_READ_PATH,
  SlugRequestSchema,
  SolanaNewpairsAlphaRequestSchema,
  SolanaRpcReadRequestSchema,
  TIME_PATH,
  UTILITY_AI_SPECS,
  UUID_PATH,
  WORDCOUNT_PATH,
  WordcountRequestSchema,
  runAiClassify,
  runAiImage,
  runAiKeywords,
  runAiOutline,
  runAiRewrite,
  runAiSentiment,
  runAiSummarize,
  runBase64Codec,
  runCryptoHash,
  runKeccakHash,
  runSlugify,
  runSolanaNewpairsAlpha,
  runSolanaRpcRead,
  runWordcount,
} from "./utility-ai-services.js";
import {
  CEX_ARB_SCANNER_PATH,
  CRYPTO_MACRO_PULSE_PATH,
  CexArbScannerRequestSchema,
  CryptoMacroPulseRequestSchema,
  MARKET_TECHNICAL_SIGNALS_PATH,
  MarketTechnicalSignalsRequestSchema,
  PERP_FUNDING_RADAR_PATH,
  PerpFundingRadarRequestSchema,
  runCexArbScanner,
  runCryptoMacroPulse,
  runMarketTechnicalSignals,
  runPerpFundingRadar,
} from "./cex-trading-services.js";
import { AgentQuestRegistry, CashbackLedger } from "./quests.js";
import {
  AGENT_WEB_SEARCH_DESCRIPTION,
  AGENT_WEB_SEARCH_INPUT_SCHEMA,
  AGENT_WEB_SEARCH_PATH,
  AgentWebSearchRequestSchema,
  PDF_TO_MARKDOWN_DESCRIPTION,
  PDF_TO_MARKDOWN_INPUT_SCHEMA,
  PDF_TO_MARKDOWN_PATH,
  PdfToMarkdownRequestSchema,
  SOLANA_TOKEN_AUDIT_DESCRIPTION,
  SOLANA_TOKEN_AUDIT_INPUT_SCHEMA,
  SOLANA_TOKEN_AUDIT_PATH,
  SolanaTokenAuditRequestSchema,
  runAgentWebSearch,
  runPdfToMarkdown,
  runSolanaTokenAudit,
} from "./v110-services.js";
import {
  computeLoyaltyTier,
  computeRebatePercent,
  extractBuyerIdentity,
  registerBuyerRetentionEngine,
  type LoyaltyTier,
} from "./buyer-retention.js";
import { registerTelegramBot, type TelegramStateStore } from "./telegram-bot.js";
import type { AppConfig } from "./config.js";
import {
  buildAgentCard,
  buildAgentRegistration,
  buildAiPluginManifest,
  buildBazaarManifest,
  buildLlmsFullTxt,
  buildLlmsTxt,
  buildMcpServerCard,
  buildOpenApiSpec,
  buildRobotsTxt,
  buildSitemapXml,
  buildWellKnownX402,
} from "./discovery.js";
import {
  MetricsTracker,
  detectWalletCapableSignal,
  extractPayerFromXPaymentHeader,
  extractSettlementFromResponseHeader,
  type PaymentProtocolHint,
} from "./metrics.js";
import {
  auditBatchContractRisk,
  auditContractRisk,
  auditDeepHoneypotRisk,
  auditWalletCompliance,
  createViemChainInspector,
  type ChainInspector,
} from "./oracle.js";
import {
  ARB_SIMULATE_DESCRIPTION,
  ARB_SIMULATE_INPUT_SCHEMA,
  ARB_SIMULATE_PATH,
  ArbSimulateRequestSchema,
  ARB_SPREAD_SCANNER_DESCRIPTION,
  ARB_SPREAD_SCANNER_INPUT_SCHEMA,
  ARB_SPREAD_SCANNER_PATH,
  ArbSpreadScannerRequestSchema,
  BASE_GAS_INPUT_SCHEMA,
  BASE_GAS_ORACLE_DESCRIPTION,
  BASE_GAS_ORACLE_PATH,
  BaseGasOracleRequestSchema,
  BASE_RPC_READ_DESCRIPTION,
  BASE_RPC_READ_INPUT_SCHEMA,
  BASE_RPC_READ_PATH,
  BaseRpcReadRequestSchema,
  BASENAME_RESOLVE_DESCRIPTION,
  BASENAME_RESOLVE_INPUT_SCHEMA,
  BASENAME_RESOLVE_PATH,
  BasenameResolveRequestSchema,
  BATCH_ENDPOINT_DESCRIPTION,
  BATCH_ENDPOINT_INPUT_SCHEMA,
  BATCH_ENDPOINT_OUTPUT_SCHEMA,
  BATCH_ENDPOINT_PATH,
  BatchRiskAuditRequestSchema,
  CLEAN_EXTRACT_DESCRIPTION,
  CLEAN_EXTRACT_INPUT_SCHEMA,
  CLEAN_EXTRACT_PATH,
  CleanExtractRequestSchema,
  COMPLIANCE_ENDPOINT_DESCRIPTION,
  COMPLIANCE_ENDPOINT_PATH,
  DEEP_ENDPOINT_DESCRIPTION,
  DEEP_ENDPOINT_OUTPUT_SCHEMA,
  DEEP_ENDPOINT_PATH,
  DEFI_YIELD_RADAR_DESCRIPTION,
  DEFI_YIELD_RADAR_INPUT_SCHEMA,
  DEFI_YIELD_RADAR_PATH,
  DefiYieldRadarRequestSchema,
  DEX_LIQUIDITY_QUOTE_DESCRIPTION,
  DEX_LIQUIDITY_QUOTE_INPUT_SCHEMA,
  DEX_LIQUIDITY_QUOTE_PATH,
  DexLiquidityQuoteRequestSchema,
  EvmAddressSchema,
  LAUNCH_RADAR_DESCRIPTION,
  LAUNCH_RADAR_INPUT_SCHEMA,
  LAUNCH_RADAR_PATH,
  LaunchRadarRequestSchema,
  LIVE_TOKEN_PRICE_DESCRIPTION,
  LIVE_TOKEN_PRICE_PATH,
  PAID_ENDPOINT_DESCRIPTION,
  PAID_ENDPOINT_INPUT_SCHEMA,
  PAID_ENDPOINT_OUTPUT_SCHEMA,
  PAID_ENDPOINT_PATH,
  PREDICTION_ODDS_DESCRIPTION,
  PREDICTION_ODDS_INPUT_SCHEMA,
  PREDICTION_ODDS_PATH,
  PredictionOddsRequestSchema,
  QUICK_VET_DESCRIPTION,
  QUICK_VET_PATH,
  TX_FIREWALL_DESCRIPTION,
  TX_FIREWALL_INPUT_SCHEMA,
  TX_FIREWALL_PATH,
  TxFirewallRequestSchema,
  TokenRiskAuditRequestSchema,
  URL_PHISHING_DESCRIPTION,
  URL_PHISHING_INPUT_SCHEMA,
  URL_PHISHING_PATH,
  UrlPhishingRequestSchema,
  WALLET_ALPHA_DESCRIPTION,
  WALLET_ALPHA_PATH,
  WEB_EXTRACT_MD_DESCRIPTION,
  WEB_EXTRACT_MD_INPUT_SCHEMA,
  WEB_EXTRACT_MD_PATH,
  WebExtractMdRequestSchema,
  WHALE_FLOW_SIGNAL_DESCRIPTION,
  WHALE_FLOW_SIGNAL_INPUT_SCHEMA,
  WHALE_FLOW_SIGNAL_PATH,
  WhaleFlowSignalRequestSchema,
  X402_TRUST_DESCRIPTION,
  X402_TRUST_INPUT_SCHEMA,
  X402_TRUST_PATH,
  X402TrustCheckRequestSchema,
} from "./schemas.js";
import {
  SsrfBlockedError,
  UpstreamDataUnavailableError,
  assertSafePublicUrlWithDns,
  buildFreeSamplesPayload,
  runArbSimulate,
  runArbSpreadScanner,
  runBaseGasOracle,
  runBaseRpcRead,
  runBasenameResolve,
  runCleanExtract,
  runDefiYieldRadar,
  runDexLiquidityQuote,
  runLaunchRadar,
  runLiveTokenPrice,
  runPredictionMarketOdds,
  runQuickVet,
  runTxFirewall,
  runUrlPhishingCheck,
  runWalletAlphaProfile,
  runWebExtractMarkdown,
  runWhaleFlowSignal,
  runX402TrustCheck,
  type DnsLookupFn,
} from "./suite-services.js";
import {
  IdempotencyStore,
  TokenBucketRateLimiter,
  type RateLimitConfig,
} from "./security.js";
import {
  renderBenchmarksMarkdown,
  renderDocsMarkdown,
  renderGeoGuideMarkdown,
  renderGuidesIndexMarkdown,
  renderLandingMarkdown,
  renderTrustMarkdown,
  sendMarkdown,
  wantsMarkdown,
} from "./markdown.js";
import {
  buildResearchJsonFeed,
  findResearchArticle,
  renderResearchArticleHtml,
  renderResearchArticleMarkdown,
  renderResearchIndexHtml,
  renderResearchIndexMarkdown,
} from "./research.js";
import {
  getWeeklyBaseThreatReport,
  renderWeeklyReportHtml,
  renderWeeklyReportMarkdown,
} from "./weekly-report.js";
import {
  buildBenchmarksJson,
  buildInstallScript,
  buildSkillMarkdown,
  findGeoGuide,
  renderBenchmarksHtml,
  renderGeoGuideHtml,
  renderGuidesIndexHtml,
  renderInstallHtml,
} from "./guides.js";
import {
  BASE_WETH_ADDRESS,
  EthTxReplayGuard,
  computeMinRequiredWei,
  createViemEthPaymentVerifier,
  formatRecommendedEthAmount,
  verifyEthOrWethPayment,
  type EthPaymentSuccess,
  type EthPaymentVerifier,
} from "./eth-payment.js";
import {
  FEATURED_BASE_TOKENS,
  renderDirectoryHtml,
  renderTradingBotsHtml,
  renderDocsHtml,
  renderFaviconSvg,
  renderLandingHtml,
  renderMethodologyHtml,
  renderSecurityAuditHtml,
  renderTokenAuditPageHtml,
  renderTrustHtml,
} from "./web.js";
import { FunnelTracker, extractAttributionSource } from "./funnel.js";
import {
  AnalyticsStore,
  classifyVisitor,
  deriveEventType,
  deviceKind,
  hashWithSalt,
  parseReferrer,
  parseUtm,
  renderAnalyticsLoginHtml,
  renderAnalyticsPanelHtml,
  uaFamily,
} from "./analytics.js";
import {
  RADAR_FEED_COST_MICRO_USD,
  RADAR_FEED_PATH,
  buildRadarFeed,
  renderCreditsCheckoutHtml,
  renderLiveRadarHtml,
} from "./radar-ui.js";

const EIP3009_TRANSFER_WITH_AUTH_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

async function verifyXPaymentHeaderPayer(
  headerValue: string | undefined,
  config: AppConfig
): Promise<string | null> {
  if (!headerValue) return null;
  try {
    const decoded = JSON.parse(Buffer.from(headerValue, "base64").toString("utf8")) as {
      payload?: {
        signature?: string;
        authorization?: {
          from?: string;
          to?: string;
          value?: string | number;
          validAfter?: string | number;
          validBefore?: string | number;
          nonce?: string;
        };
      };
    };
    const sig = decoded?.payload?.signature;
    const auth = decoded?.payload?.authorization;
    if (
      !sig ||
      typeof sig !== "string" ||
      !/^0x[a-fA-F0-9]{130}$/.test(sig) ||
      !auth ||
      typeof auth.from !== "string" ||
      !/^0x[a-fA-F0-9]{40}$/.test(auth.from) ||
      typeof auth.to !== "string" ||
      auth.to.toLowerCase() !== config.payTo.toLowerCase() ||
      typeof auth.nonce !== "string" ||
      !/^0x[a-fA-F0-9]{64}$/.test(auth.nonce)
    ) {
      return null;
    }
    const value = BigInt(auth.value ?? -1);
    const validAfter = BigInt(auth.validAfter ?? -1);
    const validBefore = BigInt(auth.validBefore ?? -1);
    const nowSec = BigInt(Math.floor(Date.now() / 1000));
    if (value < 0n || validAfter < 0n || validBefore <= nowSec) {
      return null;
    }
    const valid = await verifyTypedData({
      address: auth.from as Hex,
      domain: {
        name: config.networkMeta.usdcEip712Name,
        version: config.networkMeta.usdcEip712Version,
        chainId: BigInt(config.networkMeta.chainId),
        verifyingContract: config.networkMeta.usdcAddress as Hex,
      },
      types: EIP3009_TRANSFER_WITH_AUTH_TYPES,
      primaryType: "TransferWithAuthorization",
      message: {
        from: auth.from as Hex,
        to: auth.to as Hex,
        value,
        validAfter,
        validBefore,
        nonce: auth.nonce as Hex,
      },
      signature: sig as Hex,
    });
    return valid ? auth.from.toLowerCase() : null;
  } catch {
    return null;
  }
}

export interface CreateAppOptions {
  config: AppConfig;
  inspector?: ChainInspector;
  metrics?: MetricsTracker;
  cache?: OracleCache;
  ethPaymentVerifier?: EthPaymentVerifier;
  ethReplayGuard?: EthTxReplayGuard;
  rateLimit?: {
    free?: Partial<RateLimitConfig>;
    paid?: Partial<RateLimitConfig>;
    inbound?: Partial<RateLimitConfig>;
  };
  idempotencyStore?: IdempotencyStore;
  sharedRedeemedTxStore?: SharedRedeemedTxStore;
  paymentLedger?: PaymentLedger;
  dnsLookup?: DnsLookupFn;
  outboundFetch?: typeof fetch;
  wallScreenFetch?: typeof fetch;
  payAiFacilitator?: PayAiFacilitatorClient;
  payAiEnabled?: boolean;
  keyless?: Partial<KeylessConfig> | KeylessQuotaStore;
}

/**
 * SEC-02: Resolve client IP without blindly trusting spoofable CF-Ray /
 * CF-Connecting-IP headers. Cloudflare headers are only honored when
 * TRUST_CLOUDFLARE_HEADERS="true" (and, if CLOUDFLARE_ORIGIN_SECRET is set,
 * when x-cf-origin-secret matches via constant-time comparison).
 */
export type ClientIpRequestLike =
  | Pick<Request, "header" | "ip" | "socket">
  | {
      headers?: Record<string, string | string[] | undefined>;
      ip?: string;
      socket?: { remoteAddress?: string };
    };

export function resolveTrustedClientIp(req: ClientIpRequestLike): string {
  const readHeader = (name: string): string | undefined => {
    if ("header" in req && typeof req.header === "function") {
      return req.header(name);
    }
    const raw = (req as { headers?: Record<string, string | string[] | undefined> }).headers?.[name.toLowerCase()];
    return Array.isArray(raw) ? raw[0] : raw;
  };
  const trustCf = process.env.TRUST_CLOUDFLARE_HEADERS === "true";
  if (trustCf && readHeader("cf-ray")) {
    const cfIp = readHeader("cf-connecting-ip")?.trim();
    if (cfIp) {
      const originSecret = process.env.CLOUDFLARE_ORIGIN_SECRET?.trim();
      if (!originSecret) {
        return cfIp;
      }
      const presented = readHeader("x-cf-origin-secret")?.trim() || "";
      const a = Buffer.from(presented, "utf8");
      const b = Buffer.from(originSecret, "utf8");
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        return cfIp;
      }
    }
  }
  return req.ip || req.socket?.remoteAddress || "unknown";
}

export interface AdminAuthFailureState {
  count: number;
  lockedUntil: number;
  updatedAt: number;
}

/**
 * SEC-02: Bounded admin auth brute-force lockout tracker.
 * Never wipes active lockouts via .clear() at capacity: prunes expired
 * lockouts and stale entries first, then evicts only the oldest unlocked
 * (or oldest overall) entry FIFO/LRU.
 */
export class AdminAuthLockoutTracker {
  private readonly entries = new Map<string, AdminAuthFailureState>();
  private readonly maxEntries: number;
  private readonly maxFailures: number;
  private readonly lockoutMs: number;
  private readonly staleWindowMs: number;

  constructor(opts?: {
    maxEntries?: number;
    maxFailures?: number;
    lockoutMs?: number;
    staleWindowMs?: number;
  }) {
    this.maxEntries = opts?.maxEntries ?? 10_000;
    this.maxFailures = opts?.maxFailures ?? 10;
    this.lockoutMs = opts?.lockoutMs ?? 15 * 60_000;
    this.staleWindowMs = opts?.staleWindowMs ?? 15 * 60_000;
  }

  get size(): number {
    return this.entries.size;
  }

  getLockoutRemainingSeconds(ip: string, now = Date.now()): number {
    const state = this.entries.get(ip);
    if (!state || state.lockedUntil <= now) return 0;
    return Math.max(1, Math.ceil((state.lockedUntil - now) / 1000));
  }

  recordFailure(ip: string, now = Date.now()): { locked: boolean; state: AdminAuthFailureState } {
    const existing = this.entries.get(ip);
    if (existing) {
      // Refresh LRU insertion order
      this.entries.delete(ip);
    } else if (this.entries.size >= this.maxEntries) {
      this.evictForCapacity(now);
    }

    const cur: AdminAuthFailureState = existing
      ? { ...existing, updatedAt: now }
      : { count: 0, lockedUntil: 0, updatedAt: now };

    cur.count += 1;
    let locked = false;
    if (cur.count >= this.maxFailures) {
      cur.lockedUntil = now + this.lockoutMs;
      cur.count = 0;
      locked = true;
    }
    this.entries.set(ip, cur);
    return { locked, state: cur };
  }

  recordSuccess(ip: string): void {
    this.entries.delete(ip);
  }

  private evictForCapacity(now: number): void {
    // Pass 1: prune expired lockouts and stale unlocked counters
    for (const [k, v] of this.entries.entries()) {
      const expiredLockout = v.lockedUntil > 0 && v.lockedUntil <= now;
      const staleUnlocked = v.lockedUntil === 0 && now - v.updatedAt > this.staleWindowMs;
      if (expiredLockout || staleUnlocked) {
        this.entries.delete(k);
      }
    }
    if (this.entries.size < this.maxEntries) return;

    // Pass 2: evict oldest unlocked entry first so active lockouts are preserved
    for (const [k, v] of this.entries.entries()) {
      if (v.lockedUntil <= now) {
        this.entries.delete(k);
        if (this.entries.size < this.maxEntries) return;
      }
    }

    // Pass 3: if 100% of entries are active lockouts, evict only the oldest entry
    while (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      this.entries.delete(oldestKey);
    }
  }
}

export function createApp(options: CreateAppOptions): {
  app: Express;
  metrics: MetricsTracker;
  cache: OracleCache;
  webhookStore: WebhookStore;
  creditStore: PrepaidCreditStore;
  cashbackLedger: CashbackLedger;
  sharedRedeemedTxStore: SharedRedeemedTxStore;
  paymentLedger: PaymentLedger;
  telegramStore: TelegramStateStore;
} {
  const { config } = options;
  // payTo integrity (defense in depth with server.ts): in production on
  // mainnet, refuse to build an app whose settlement wallet differs from
  // the pinned constants, even if env/config were tampered with.
  if (config.network === "base" && process.env.NODE_ENV === "production") {
    assertPinnedPayTo({ evmPayTo: config.payTo, solanaPayTo: config.solanaPayTo, tronPayTo: config.tronPayTo, env: process.env });
  }
  const payAiClient =
    options.payAiFacilitator ??
    createPayAiFacilitatorClient({
      cdpFacilitatorUrl: config.facilitatorConfig.url,
      cdpAuthHeaders: config.facilitatorConfig.createAuthHeaders,
    });
  const isPayAiMultiChainActive =
    (options.payAiEnabled ?? process.env.PAYAI_ENABLED !== "false") &&
    config.network === "base";
  const inspector =
    options.inspector ??
    createViemChainInspector(
      { [config.network]: config.rpcUrl },
      config.fallbackRpcUrls.length > 0 ? { [config.network]: config.fallbackRpcUrls } : undefined
    );
  const ethPaymentVerifier =
    options.ethPaymentVerifier ??
    createViemEthPaymentVerifier(
      { [config.network]: config.rpcUrl },
      config.fallbackRpcUrls.length > 0 ? { [config.network]: config.fallbackRpcUrls } : undefined
    );
  const dataDir = dirname(config.metricsLogPath);
  const funnelTracker = FunnelTracker.forDataDir(dataDir);
  const ethReplayGuard =
    options.ethReplayGuard ??
    new EthTxReplayGuard(join(dataDir, "eth-replay-guard.jsonl"));
  const metrics = options.metrics ?? new MetricsTracker(config.metricsLogPath);
  const cache = options.cache ?? new OracleCache(config.cacheTtlMs);
  const recentFeed = new RecentFeedStore(50);
  const idempotencyStore = options.idempotencyStore ?? new IdempotencyStore();
  const freeRateLimiter = new TokenBucketRateLimiter({
    capacity: options.rateLimit?.free?.capacity ?? 300,
    refillPerSecond: options.rateLimit?.free?.refillPerSecond ?? 5,
    maxTrackedIps: options.rateLimit?.free?.maxTrackedIps ?? 10_000,
  });
  // Consent-based inbound checks get a much tighter bucket than free reads:
  // burst 20, sustained ~20/min per IP.
  const inboundRateLimiter = new TokenBucketRateLimiter({
    capacity: options.rateLimit?.inbound?.capacity ?? 20,
    refillPerSecond: options.rateLimit?.inbound?.refillPerSecond ?? 1 / 3,
    maxTrackedIps: options.rateLimit?.inbound?.maxTrackedIps ?? 10_000,
  });
  const paidOverrideLimiter = options.rateLimit?.paid
    ? new TokenBucketRateLimiter({
        capacity: options.rateLimit.paid.capacity ?? 120,
        refillPerSecond: options.rateLimit.paid.refillPerSecond ?? 10,
        maxTrackedIps: options.rateLimit.paid.maxTrackedIps ?? 10_000,
      })
    : null;
  const paidTierLimiters: Record<LoyaltyTier | "FallbackIp", TokenBucketRateLimiter> = {
    Bronze: new TokenBucketRateLimiter({ capacity: 60, refillPerSecond: 5, maxTrackedIps: 10_000 }),
    Silver: new TokenBucketRateLimiter({ capacity: 120, refillPerSecond: 10, maxTrackedIps: 10_000 }),
    Gold: new TokenBucketRateLimiter({ capacity: 220, refillPerSecond: 18, maxTrackedIps: 10_000 }),
    Whale: new TokenBucketRateLimiter({ capacity: 360, refillPerSecond: 30, maxTrackedIps: 10_000 }),
    // Anonymous paid-route probes (e.g. catalog discovery checks that send ~120
    // consecutive 402 probes) get a 300 burst so they are not cut off with 429s.
    FallbackIp: new TokenBucketRateLimiter({ capacity: 300, refillPerSecond: 10, maxTrackedIps: 10_000 }),
  };
  const bootTime = Date.now();
  // SEC-04: Keep Ed25519 attestation key strictly decoupled from ADMIN_API_KEY
  const attestationSigner = createAttestationSigner(
    config.publicBaseUrl,
    process.env.BASEGUARD_ATTESTATION_SEED?.trim() || undefined
  );
  // SEC-01: In-flight deduplication lock for multi-chain x402 verify->settle race protection
  const payAiInFlightSignatures = new Set<string>();

  const app = express();
  app.disable("x-powered-by");
  const rawTrustProxy = Number(process.env.TRUST_PROXY_HOPS);
  const trustProxyHops =
    Number.isInteger(rawTrustProxy) && rawTrustProxy >= 0
      ? rawTrustProxy
      : process.env.VITEST === "true"
        ? 1
        : 2;
  app.set("trust proxy", trustProxyHops);
  // Creem webhook signature is HMAC over the RAW body: parse it raw, first.
  app.use("/webhooks/creem", express.raw({ type: "*/*", limit: "256kb" }));
  // Signed reports can exceed the default JSON limit when pasted for verification.
  app.use("/api/v1/verify", express.json({ limit: "2mb" }));
  // Wall precheck may carry a base64 logo upload (max 512KB decoded).
  app.use("/api/v1/wall/precheck", express.json({ limit: "1mb" }));
  app.use(express.json({ limit: "64kb" }));
  app.use("/admin/analytics/login", express.urlencoded({ extended: false, limit: "4kb" }));

  // First-party visitor analytics (privacy-conscious: salted IP hash only,
  // no fingerprinting, no third parties, batched async writes).
  app.use((req: Request, res: Response, next: NextFunction) => {
    const startedAt = Date.now();
    const path = req.path || "/";
    // Session cookie for browser page views (first-party, random, HttpOnly).
    const cookieHeader = req.header("cookie") || "";
    const sidMatch = cookieHeader.match(/(?:^|;\s*)bg_sid=([a-f0-9]{32})/);
    let sessionRaw = sidMatch?.[1] || "";
    const ua = req.header("user-agent") || "";
    const visitorClass = classifyVisitor(ua, path, {
      accept: req.header("accept"),
      acceptLanguage: req.header("accept-language"),
    });
    if (!sessionRaw && req.method === "GET" && visitorClass === "human_candidate") {
      sessionRaw = crypto.randomBytes(16).toString("hex");
      const xfProto = (req.header("x-forwarded-proto") || "").split(",")[0].trim().toLowerCase();
      const secure = xfProto === "https" || req.secure;
      res.append(
        "Set-Cookie",
        `bg_sid=${sessionRaw}; Path=/; Max-Age=${30 * 24 * 3600}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`
      );
    }
    res.on("finish", () => {
      try {
        if (path.startsWith("/admin/analytics") || path === "/api/v1/admin/analytics" || path === "/favicon.svg") {
          return;
        }
        const normalizedPath = path.replace(/\/+$/, "").toLowerCase() || "/";
        const isPaidRoute = isPaidRouteMatch(req.method.toUpperCase(), normalizedPath);
        const clientIp = resolveTrustedClientIp(req);
        const utm = parseUtm(req.query as Record<string, unknown>);
        const ref = parseReferrer(req.header("referer") || req.header("referrer"));
        const day = new Date().toISOString().slice(0, 10);
        const sessionHash = analyticsStore.hashSession(
          sessionRaw || `${clientIp}|${ua}|${day}`
        );
        analyticsStore.record({
          ts: new Date().toISOString(),
          path: path.slice(0, 200),
          method: req.method,
          status: res.statusCode,
          durationMs: Date.now() - startedAt,
          eventType: deriveEventType(path, req.method, res.statusCode, isPaidRoute),
          visitorClass,
          uaFamily: uaFamily(ua),
          device: deviceKind(ua),
          referrerDomain: ref.referrerDomain,
          referrerPath: ref.referrerPath,
          utmSource: utm.utmSource,
          utmMedium: utm.utmMedium,
          utmCampaign: utm.utmCampaign,
          country:
            req.header("cf-ipcountry")?.trim() ||
            req.header("x-vercel-ip-country")?.trim() ||
            req.header("x-country")?.trim() ||
            null,
          city: req.header("cf-ipcity")?.trim() || null,
          ipHash: analyticsStore.hashIp(clientIp),
          sessionHash,
          selfTest:
            utm.utmSource === "selftest" ||
            req.header("x-baseguard-selftest") === "1" ||
            /baseguardselftest/i.test(ua),
        });
      } catch {
        // analytics must never break a request
      }
    });
    next();
  });

  const paidMicroUsdcMap: Record<string, number> = {
    [PAID_ENDPOINT_PATH]: config.priceAtomicUsdc,
    [DEEP_ENDPOINT_PATH]: config.deepPriceAtomicUsdc,
    [BATCH_ENDPOINT_PATH]: config.batchPriceAtomicUsdc,
    [COMPLIANCE_ENDPOINT_PATH]: config.compliancePriceAtomicUsdc,
    [TX_FIREWALL_PATH]: config.txFirewallPriceAtomicUsdc,
    [LAUNCH_RADAR_PATH]: config.launchRadarPriceAtomicUsdc,
    [X402_TRUST_PATH]: 5_000,
    [CLEAN_EXTRACT_PATH]: 5_000,
    [WALLET_ALPHA_PATH]: config.walletAlphaPriceAtomicUsdc,
    [QUICK_VET_PATH]: 3_000,
    [BASE_GAS_ORACLE_PATH]: 2_000,
    [URL_PHISHING_PATH]: 5_000,
    [LIVE_TOKEN_PRICE_PATH]: 2_000,
    [PREDICTION_ODDS_PATH]: 3_000,
    [BASENAME_RESOLVE_PATH]: 1_000,
    [DEX_LIQUIDITY_QUOTE_PATH]: 2_000,
    [WHALE_FLOW_SIGNAL_PATH]: 3_000,
    [ARB_SPREAD_SCANNER_PATH]: config.arbSpreadScannerPriceAtomicUsdc,
    [WEB_EXTRACT_MD_PATH]: 2_000,
    [BASE_RPC_READ_PATH]: 1_000,
    [DEFI_YIELD_RADAR_PATH]: 4_000,
    [ARB_SIMULATE_PATH]: 1_000,
    [SOLANA_TOKEN_AUDIT_PATH]: 4_000,
    [AGENT_WEB_SEARCH_PATH]: 3_000,
    [PDF_TO_MARKDOWN_PATH]: 3_000,
    [LLM_CHAT_PATH]: 3_000,
    [PRE_TRADE_BUNDLE_PATH]: PRE_TRADE_BUNDLE_ATOMIC_USDC,
    [POLYMARKET_ARB_DETECTOR_PATH]: POLYMARKET_ARB_DETECTOR_ATOMIC_USDC,
    [PERP_LIQUIDATION_RADAR_PATH]: PERP_LIQUIDATION_RADAR_ATOMIC_USDC,
    [MEV_SLIPPAGE_SIMULATOR_PATH]: MEV_SLIPPAGE_SIMULATOR_ATOMIC_USDC,
    [SMART_MONEY_PNL_PATH]: SMART_MONEY_PNL_ATOMIC_USDC,
    [CRYPTO_CATALYST_SIGNAL_PATH]: CRYPTO_CATALYST_SIGNAL_ATOMIC_USDC,
    [SIGNED_COMPLIANCE_CERTIFICATE_PATH]: SIGNED_COMPLIANCE_CERTIFICATE_ATOMIC_USDC,
    [SIGNED_PRICE_ATTESTATION_PATH]: SIGNED_PRICE_ATTESTATION_ATOMIC_USDC,
    [MCP_SECURITY_EVAL_PATH]: MCP_SECURITY_EVAL_ATOMIC_USDC,
    [CHAT_COMPLETIONS_PATH]: 10_000,
    [ACTION_GATE_PATH]: 10_000,
    [INSPECT_GET_PATH]: 5_000,
    [MULTICHAIN_RPC_PATH]: 2_000,
    [DEEP_RESEARCH_PATH]: 50_000,
    [SCRAPE_STRUCTURED_PATH]: 20_000,
    [DOMAIN_INTEL_PATH]: 15_000,
    [COMPANY_INTEL_PATH]: 150_000,
    [FULL_DUE_DILIGENCE_PATH]: 250_000,
    ...Object.fromEntries(UTILITY_AI_SPECS.map((s) => [s.path, s.priceAtomicUsdc])),
  };
  const totalPaidEndpointCount = Object.keys(paidMicroUsdcMap).length;
  const paidGetPaths = new Set([
    INSPECT_GET_PATH,
    ...UTILITY_AI_SPECS.filter((s) => s.method === "GET").map((s) => s.path),
  ]);
  const isPaidRouteMatch = (methodUpper: string, normalizedPath: string): boolean =>
    (methodUpper === "POST" || (methodUpper === "GET" && paidGetPaths.has(normalizedPath))) &&
    normalizedPath in paidMicroUsdcMap;
  const utilityAiSpecByPath = new Map(UTILITY_AI_SPECS.map((s) => [s.path, s]));
  const serviceRequestStore = new ServiceRequestStore(
    resolvePersistentFilePath(
      process.env.SERVICE_REQUESTS_STATE_PATH,
      "service-requests.json",
      dataDir
    )
  );
  const sharedRedeemedTxStore =
    options.sharedRedeemedTxStore ??
    (options.paymentLedger
      ? new SharedRedeemedTxStore(options.paymentLedger)
      : new SharedRedeemedTxStore(
          resolvePersistentFilePath(
            process.env.REDEEMED_TX_STATE_PATH,
            "baseguard-redeemed-txs.json",
            dataDir
          )
        ));
  const paymentLedger = sharedRedeemedTxStore.getPaymentLedger();
  const cashbackLedger = new CashbackLedger(
    resolvePersistentFilePath(process.env.CASHBACK_STATE_PATH, "baseguard-cashback.json", dataDir)
  );
  const creditStore = new PrepaidCreditStore(
    resolvePersistentFilePath(process.env.CREDITS_STATE_PATH, "baseguard-credits.json", dataDir),
    sharedRedeemedTxStore
  );
  const scoreLedger = createScoreLedger(dataDir);
  const canaryWatchStore = new CanaryWatchStore(
    resolvePersistentFilePath(process.env.BASEGUARD_CANARY_PATH, "canary-watches.json", dataDir)
  );
  const agentWallStore = new AgentWallStore(
    resolvePersistentFilePath(process.env.BASEGUARD_WALL_PATH, "agent-wall.json", dataDir)
  );
  if (process.env.VITEST !== "true") {
    agentWallStore.seedVerifiedOnchainClaims();
    agentWallStore.seedSipitenoBarterBlock();
  }
  const wallLogoStore = new WallLogoStore(join(dataDir, "wall-logos"));
  const spotlightStore = new SpotlightStore(
    resolvePersistentFilePath(process.env.BASEGUARD_SPOTLIGHT_PATH, "spotlight.json", dataDir)
  );
  const analyticsStore = new AnalyticsStore(
    process.env.BASEGUARD_ANALYTICS_PATH?.trim() ||
      resolvePersistentFilePath(undefined, "visitor-analytics.jsonl", dataDir),
    process.env.ANALYTICS_IP_SALT?.trim() || config.adminApiKey || "baseguard-analytics-v1"
  );
  if (process.env.VITEST !== "true") {
    // Recorded 7-day snapshot from 2026-12-29 11:53 Dubai (07:53 UTC), taken
    // before that day's counter reset wiped local analytics events. Shown
    // publicly as a labeled historical baseline (decaying over 7 days, fully
    // gone by 2027-01-05 11:53 Dubai), never as live-measured traffic.
    // Source split was recorded Dec 27-29, so it does not sum to the totals.
    analyticsStore.setMigrationBaseline({
      capturedAtIso: "2026-12-29T07:53:00Z",
      label: "Recorded before counter reset on Dec 29, 2026 (7-day snapshot, Dec 29 11:53 Dubai)",
      agentAndMcpRequests: 27384,
      humanVisits: 8192,
      discoveryReads: 668,
      samplersExcluded: 61946,
      sources: {
        mail: 38,
        x: 4,
        instagram: 0,
        tiktok: 0,
        youtube: 2,
        reddit: 0,
        product_hunt: 15,
        search: 8,
        direct: 4414,
        agent_mcp: 14581,
        other: 102,
      },
    });
  }
  let spotlightClaimChain: Promise<unknown> = Promise.resolve();
  const withSpotlightClaimLock = <T,>(fn: () => Promise<T>): Promise<T> => {
    const run = spotlightClaimChain.then(fn, fn);
    spotlightClaimChain = run.catch(() => undefined);
    return run;
  };
  // Serializes wall claims so tier price (by sold count) and tile
  // assignment are atomic across concurrent buyers.
  let wallClaimChain: Promise<unknown> = Promise.resolve();
  const withWallClaimLock = <T,>(fn: () => Promise<T>): Promise<T> => {
    const run = wallClaimChain.then(fn, fn);
    wallClaimChain = run.catch(() => undefined);
    return run;
  };
  // Daily prospective outcome labeling (in-app scheduler; the admin
  // endpoint below remains for manual passes). Disabled in tests and via
  // OUTCOME_LABELER_SCHEDULER=off.
  if (
    process.env.NODE_ENV !== "test" &&
    !process.env.VITEST &&
    process.env.OUTCOME_LABELER_SCHEDULER !== "off"
  ) {
    startOutcomeLabelerScheduler(scoreLedger);
  }

  const mapToLedgerVerdict = (raw: string): ScoreLedgerVerdict => {
    const upper = raw.trim().toUpperCase();
    if (upper === "SAFE") return "SAFE";
    if (upper === "CAUTION" || upper === "MEDIUM") return "CAUTION";
    if (upper === "HIGH_RISK" || upper === "HIGH") return "HIGH_RISK";
    if (upper === "CRITICAL") return "CRITICAL";
    if (upper === "PASS") return "PASS";
    if (upper === "WARN") return "WARN";
    if (upper === "FAIL") return "FAIL";
    return "CAUTION";
  };

  const keylessStore =
    options.keyless instanceof KeylessQuotaStore
      ? options.keyless
      : new KeylessQuotaStore(options.keyless);
  const internalKeylessToken = crypto.randomBytes(24).toString("hex");

  const matchMarketplaceProxySecret = (
    req: Request
  ): { matched: true; rail: "rapidapi-subscription" | "apihub-subscription"; payer: string } | { matched: false } => {
    const timingSafeMatch = (expected: string | undefined, provided: string | undefined): boolean => {
      if (!expected || !provided) return false;
      const a = Buffer.from(expected, "utf8");
      const b = Buffer.from(provided, "utf8");
      return a.length === b.length && crypto.timingSafeEqual(a, b);
    };

    const rapidSecret = process.env.RAPIDAPI_PROXY_SECRET?.trim();
    const providedRapidSecret = req.header("X-RapidAPI-Proxy-Secret")?.trim();
    if (timingSafeMatch(rapidSecret, providedRapidSecret)) {
      return {
        matched: true,
        rail: "rapidapi-subscription",
        payer: req.header("X-RapidAPI-User")?.trim() || "rapidapi-subscriber",
      };
    }

    const apihubSecret = process.env.APIHUB_PROXY_SECRET?.trim();
    const providedApihubSecret = req.header("X-APIHub-Secret")?.trim();
    if (timingSafeMatch(apihubSecret, providedApihubSecret)) {
      return {
        matched: true,
        rail: "apihub-subscription",
        payer: req.header("X-APIHub-User")?.trim() || "apihub-subscriber",
      };
    }

    return { matched: false };
  };

  // Buyer Retention, In-Band Cross-Sell, Loyalty & Universal Bot Alias Normalizer
  const buyerRetention = registerBuyerRetentionEngine(app, {
    dataDir,
    isPaidEndpoint: isPaidRouteMatch,
  });

  // CORS + Agent-friendly discovery + Hardened HTTP Security Headers
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization, X-API-Key, X-BaseGuard-Key, X-BaseGuard-Free-Trial, X-PAYMENT, PAYMENT-SIGNATURE, X-PAYMENT-ETH-TX, Idempotency-Key, X-RapidAPI-Key, X-RapidAPI-Host, X-RapidAPI-Proxy-Secret, X-APIHub-Secret"
    );
    res.setHeader(
      "Access-Control-Expose-Headers",
      "Link, PAYMENT-REQUIRED, X-PAYMENT-REQUIRED, WWW-Authenticate, X-PAYMENT-RESPONSE, PAYMENT-RESPONSE, X-Payment-Verified, X-BaseGuard-Schema-Valid, X-PAYMENT-RAIL, X-Attestation-Signature, X-Attestation-Key-Id, X-Attestation-Payload-Hash, X-Idempotency-Replayed, Idempotency-Key, x-markdown-tokens, Content-Signal, X-RateLimit-Limit, X-RateLimit-Remaining, Retry-After, X-Agent-Card, X-LLMs-Txt, X-x402-Bazaar, X-OpenAPI-Spec, X-Oracle-Latency-Ms, X-Oracle-Cache, X-BaseGuard-Loyalty-Tier, X-BaseGuard-Buyer-Calls, X-BaseGuard-Next-Action, X-BaseGuard-Credits-Remaining-Usd, X-BaseGuard-Rebate-Percent, X-BaseGuard-Tier, X-BaseGuard-Quota-Limit, X-BaseGuard-Quota-Remaining, X-BaseGuard-Quota-Reset"
    );
    res.setHeader("X-Agent-Card", `${config.publicBaseUrl}/.well-known/agent-card.json`);
    res.setHeader("X-LLMs-Txt", `${config.publicBaseUrl}/llms.txt`);
    res.setHeader("X-x402-Bazaar", `${config.publicBaseUrl}/api/v1/bazaar.json`);
    res.setHeader("X-OpenAPI-Spec", `${config.publicBaseUrl}/openapi.json`);
    res.append("Link", buildApiCatalogLinkHeader(config.publicBaseUrl));
    // Hardened HTTP Security Headers (CSP, HSTS, nosniff, Clickjacking & Cross-Origin isolation)
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
    );
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
    next();
  });

  // Memory-Bounded Buyer-Identity-Aware Tiered Token-Bucket Rate Limiter
  app.use((req: Request, res: Response, next: NextFunction) => {
    const normalizedPath = req.path.replace(/\/+$/, "").toLowerCase() || "/";
    const methodUpper = req.method.toUpperCase();
    const isPaidRoute = isPaidRouteMatch(methodUpper, normalizedPath);
    const clientIp = resolveTrustedClientIp(req);

    let limiter: TokenBucketRateLimiter;
    let bucketKey: string;
    if (isPaidRoute) {
      const identity = extractBuyerIdentity(req);
      const isVerifiedIdentity =
        identity.isAuthenticatedIdentity &&
        (identity.kind !== "apikey" ||
          Boolean(identity.rawApiKey && creditStore.getAccount(identity.rawApiKey)));
      if (paidOverrideLimiter) {
        limiter = paidOverrideLimiter;
        bucketKey = isVerifiedIdentity ? identity.buyerId : clientIp;
      } else if (isVerifiedIdentity) {
        const tier = buyerRetention.getBuyerTier(identity.buyerId);
        limiter = paidTierLimiters[tier];
        bucketKey = identity.buyerId;
      } else {
        limiter = paidTierLimiters.FallbackIp;
        bucketKey = `ip:${clientIp}`;
      }
    } else {
      limiter = freeRateLimiter;
      bucketKey = clientIp;
    }

    const verdict = limiter.consume(bucketKey);
    res.setHeader("X-RateLimit-Limit", String(verdict.limit));
    res.setHeader("X-RateLimit-Remaining", String(verdict.remaining));
    if (!verdict.allowed) {
      res.setHeader("Retry-After", String(verdict.retryAfterSeconds));
      res.status(429).json({
        error: "RATE_LIMIT_EXCEEDED",
        message: "Too many requests. Retry after the specified backoff window.",
        retryAfterSeconds: verdict.retryAfterSeconds,
      });
      return;
    }
    next();
  });

  // Admin brute-force lockout: 10 failed admin auths from one IP lock admin
  // surfaces for 15 minutes. Successful auth clears the counter.
  const adminAuthFailures = new AdminAuthLockoutTracker({
    maxEntries: 10_000,
    maxFailures: 10,
    lockoutMs: 15 * 60_000,
  });
  const isAdminPath = (path: string): boolean =>
    path.startsWith("/admin/") ||
    path.startsWith("/api/v1/admin/") ||
    path === "/api/v1/metrics" ||
    path === "/api/v1/ledger/label-outcomes";
  app.use((req: Request, res: Response, next: NextFunction) => {
    const path = (req.path || "/").replace(/\/+$/, "").toLowerCase() || "/";
    if (!isAdminPath(path)) { next(); return; }
    const ip = resolveTrustedClientIp(req);
    const retry = adminAuthFailures.getLockoutRemainingSeconds(ip);
    if (retry > 0) {
      res.setHeader("Retry-After", String(retry));
      res.status(429).json({ error: "ADMIN_LOCKED", message: "Too many failed admin attempts. Try again later.", retryAfterSeconds: retry });
      return;
    }
    res.on("finish", () => {
      if (res.statusCode === 401) {
        const { locked } = adminAuthFailures.recordFailure(ip);
        if (locked) {
          console.warn(`[SECURITY-ALARM] admin auth lockout for ip-hash-bucket after repeated failures on ${path}`);
        }
      } else if (res.statusCode >= 200 && res.statusCode < 300) {
        adminAuthFailures.recordSuccess(ip);
      }
    });
    next();
  });

  // Tight per-IP limits on reservation/claim surfaces: precheck locks a
  // tile/slot for 60 minutes, so unauthenticated reservation spam is a
  // denial-of-inventory attack without this.
  const sensitiveLimiters: Record<string, TokenBucketRateLimiter> = {
    precheck: new TokenBucketRateLimiter({ capacity: 15, refillPerSecond: 1 / 20, maxTrackedIps: 10_000 }),
    claim: new TokenBucketRateLimiter({ capacity: 30, refillPerSecond: 1, maxTrackedIps: 10_000 }),
    preview: new TokenBucketRateLimiter({ capacity: 20, refillPerSecond: 1 / 10, maxTrackedIps: 10_000 }),
  };
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (req.method.toUpperCase() !== "POST") { next(); return; }
    const path = (req.path || "/").replace(/\/+$/, "").toLowerCase();
    const kind =
      path === "/api/v1/wall/precheck" || path === "/api/v1/wall/tip/precheck" || path === "/api/v1/spotlight/precheck"
        ? "precheck"
        : path === "/api/v1/wall/claim" || path === "/api/v1/spotlight/claim"
          ? "claim"
          : path === "/api/v1/report/preview" || path === "/api/v1/credits/topup"
            ? "preview"
            : null;
    if (!kind) { next(); return; }
    const ip = resolveTrustedClientIp(req);
    const verdict = sensitiveLimiters[kind].consume(ip);
    if (!verdict.allowed) {
      res.setHeader("Retry-After", String(verdict.retryAfterSeconds));
      res.status(429).json({ error: "RATE_LIMIT_EXCEEDED", message: "Too many requests. Retry after the specified backoff window.", retryAfterSeconds: verdict.retryAfterSeconds });
      return;
    }
    next();
  });

  // Telemetry & Revenue Tracking Middleware (with 402 Forensic Reverse-Engineering)
  app.use((req: Request, res: Response, next: NextFunction) => {
    const start = Date.now();
    const normalizedPath = req.path.replace(/\/+$/, "").toLowerCase() || "/";
    const methodUpper = req.method.toUpperCase();
    const isPaidEndpoint =
      (methodUpper === "POST" || (methodUpper === "GET" && paidGetPaths.has(normalizedPath))) &&
      normalizedPath in paidMicroUsdcMap;
    const paidAmountMicroUsdc = paidMicroUsdcMap[normalizedPath] ?? config.priceAtomicUsdc;
    const rawV2PaymentSig = req.header("PAYMENT-SIGNATURE");
    const rawV1Payment = req.header("X-PAYMENT");
    const rawEthTx = req.header("X-PAYMENT-ETH-TX");
    const hasPaymentHeader = Boolean(rawV2PaymentSig || rawV1Payment || rawEthTx);
    const protocolHint: PaymentProtocolHint = rawEthTx
      ? "eth-tx"
      : rawV1Payment
        ? "x402-v1"
        : rawV2PaymentSig
          ? "x402-v2"
          : "unpaid-probe";
    const headerPayer =
      extractPayerFromXPaymentHeader(rawV1Payment) ??
      extractPayerFromXPaymentHeader(rawV2PaymentSig);

    res.on("finish", () => {
      const latencyMs = Date.now() - start;
      const userAgent = req.header("User-Agent") || null;
      const walletSignature = detectWalletCapableSignal(userAgent);
      const walletCapableSignal = walletSignature !== null;

      if (isPaidEndpoint) {
        if (res.getHeader("X-Idempotency-Replayed") === "true") {
          return;
        }
        const settlement = extractSettlementFromResponseHeader(
          res.getHeader("PAYMENT-RESPONSE") || res.getHeader("X-PAYMENT-RESPONSE")
        );
        const failureReason =
          typeof res.locals.forensicFailureReason === "string"
            ? res.locals.forensicFailureReason
            : null;
        const requestedPriceUsd = `$${(paidAmountMicroUsdc / 1_000_000).toString()}`;
        const bodyKeys =
          req.body && typeof req.body === "object" && !Array.isArray(req.body)
            ? Object.keys(req.body as Record<string, unknown>).slice(0, 10)
            : [];
        const acceptHeader = req.header("Accept") || null;

        if (res.statusCode === 402) {
          metrics.record({
            timestamp: new Date().toISOString(),
            type: hasPaymentHeader ? "PAYMENT_FAILED" : "402_CHALLENGE",
            method: req.method,
            path: req.path,
            statusCode: 402,
            latencyMs,
            payer: headerPayer,
            amountMicroUsdc: 0,
            network: config.network,
            txHash: null,
            userAgent,
            protocolHint,
            hasPaymentHeader,
            walletCapableSignal,
            walletSignature,
            failureReason,
            requestedPriceUsd,
            bodyKeys,
            acceptHeader,
          });
        } else if (res.statusCode >= 200 && res.statusCode < 300 && res.locals.paymentRail === "KEYLESS_FREE") {
          metrics.record({
            timestamp: new Date().toISOString(),
            type: "FREE_REQUEST",
            method: req.method,
            path: req.path,
            statusCode: res.statusCode,
            latencyMs,
            payer: null,
            amountMicroUsdc: 0,
            network: config.network,
            txHash: null,
            userAgent,
          });
        } else if (res.statusCode >= 200 && res.statusCode < 300) {
          metrics.record({
            timestamp: new Date().toISOString(),
            type: "PAYMENT_SETTLED",
            method: req.method,
            path: req.path,
            statusCode: res.statusCode,
            latencyMs,
            payer: settlement?.payer ?? headerPayer,
            amountMicroUsdc: paidAmountMicroUsdc,
            network: config.network,
            txHash: settlement?.transaction ?? null,
            userAgent,
            protocolHint,
            hasPaymentHeader,
            walletCapableSignal,
            walletSignature,
            failureReason: null,
            requestedPriceUsd,
            bodyKeys,
            acceptHeader,
          });
          const rawRef =
            req.body && typeof req.body === "object" && typeof (req.body as { referrerWallet?: unknown }).referrerWallet === "string"
              ? (req.body as { referrerWallet: string }).referrerWallet.trim()
              : "";
          const settledPayer =
            settlement?.payer ??
            headerPayer ??
            (typeof res.locals.payer === "string" ? res.locals.payer : null);
          const paymentRailHeader = String(
            res.getHeader("X-PAYMENT-RAIL") || res.locals.paymentRail || ""
          );
          const NON_REFERRAL_RAILS = new Set([
            "PREPAID_API_KEY",
            "rapidapi-subscription",
            "apihub-subscription",
            "KEYLESS_FREE",
          ]);
          const isNonReferralRail = NON_REFERRAL_RAILS.has(paymentRailHeader);
          const isIdempotencyReplay = String(res.getHeader("X-Idempotency-Replayed") || "") === "true";
          const isSelfReferral = Boolean(
            settledPayer && rawRef && settledPayer.toLowerCase() === rawRef.toLowerCase()
          );
          if (
            /^0x[a-fA-F0-9]{40}$/.test(rawRef) &&
            !isSelfReferral &&
            !isNonReferralRail &&
            !isIdempotencyReplay
          ) {
            cashbackLedger.recordReferral(rawRef, paidAmountMicroUsdc, settledPayer);
          }
        }
      } else if (req.path !== "/api/v1/metrics") {
        metrics.record({
          timestamp: new Date().toISOString(),
          type: "FREE_REQUEST",
          method: req.method,
          path: req.path,
          statusCode: res.statusCode,
          latencyMs,
          payer: null,
          amountMicroUsdc: 0,
          network: config.network,
          txHash: null,
          userAgent,
        });
      }
    });

    next();
  });

  // ---------------------------------------------------------------------------
  // Discovery Layer (ERC-8004, A2A, llms.txt, x402 Bazaar)
  // ---------------------------------------------------------------------------
  app.get("/favicon.svg", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "image/svg+xml; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=86400");
    res.send(renderFaviconSvg());
  });

  // Official MCP Registry HTTP domain-ownership proof (xyz.baseguard namespace).
  // Public half of the Ed25519 publisher key; private half stays offline.
  // Honors MCP_REGISTRY_AUTH_TXT env override when set, otherwise serves the production key.
  app.get("/.well-known/mcp-registry-auth", (_req: Request, res: Response) => {
    const token =
      process.env.MCP_REGISTRY_AUTH_TXT?.trim() ||
      "v=MCPv1; k=ed25519; p=iIu+7NzVnVFqAhOzk5TjomCXQFBHSyLbj9uPC7safrM=\n";
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).type("text/plain; charset=utf-8").send(token);
  });

  app.get("/.well-known/agent-card.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildAgentCard(config));
  });

  // A2A v1.0 standard alias path
  app.get("/.well-known/agent.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildAgentCard(config));
  });

  // Official MCP Server Card discovery path
  app.get("/.well-known/mcp/server-card.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildMcpServerCard(config));
  });

  app.get("/.well-known/agent-registration.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildAgentRegistration(config));
  });

  const buildLlmsWithSponsored = () => {
    const base = buildLlmsTxt(config);
    // GEO: sponsored sections go AFTER the core technical reference so AI crawlers read
    // the BaseGuard (baseguard.xyz) definition, install and pricing first.
    const spotlight = buildSpotlightLlmsSection(config.publicBaseUrl, spotlightStore);
    return base.trimEnd() + "\n" + spotlight + buildWallLlmsSection(config.publicBaseUrl, agentWallStore, analyticsStore.publicWallReach(7));
  };

  app.get("/llms.txt", (_req: Request, res: Response) => {
    sendMarkdown(res, buildLlmsWithSponsored(), "public, max-age=60");
  });

  app.get("/api/llms.txt", (_req: Request, res: Response) => {
    sendMarkdown(res, buildLlmsWithSponsored(), "public, max-age=60");
  });

  app.get("/llms-full.txt", (_req: Request, res: Response) => {
    sendMarkdown(res, buildLlmsFullTxt(config), "public, max-age=300");
  });

  app.get("/enforcer.mjs", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(renderStandaloneEnforcerModule());
  });

  app.get("/openapi.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildOpenApiSpec(config));
  });

  app.get("/.well-known/ai-plugin.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildAiPluginManifest(config));
  });

  app.get("/.well-known/x402.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildWellKnownX402(config));
  });

  // Bare /.well-known/x402 alias used by x402 discovery crawlers
  app.get("/.well-known/x402", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildWellKnownX402(config));
  });

  // PayTo discovery alias probed by x402 settlement indexers
  app.get("/.well-known/x402-payto.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json({
      version: 1,
      payTo: config.payTo,
      network: config.network,
      asset: "USDC",
      x402Manifest: `${config.publicBaseUrl}/.well-known/x402`,
      jwks: `${config.publicBaseUrl}/.well-known/jwks.json`,
      facilitators: ["coinbase-cdp", "payai", "ultravioleta"],
    });
  });

  app.get("/.well-known/jwks.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.json(attestationSigner.getJwks());
  });

  // RFC 9727 API Catalog (application/linkset+json)
  app.get(API_CATALOG_PATH, (_req: Request, res: Response) => {
    res.setHeader("Content-Type", API_CATALOG_CONTENT_TYPE);
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(JSON.stringify(buildApiCatalog(config.publicBaseUrl)));
  });

  // 402 Index domain claim verification (hash only, not a secret)
  app.get("/.well-known/402index-verify.txt", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).type("text/plain; charset=utf-8").send("6222427e9297871bc1f4e5c902419f12f50dceee8796372e7bec8339716c7642");
  });

  // Glama MCP Connector Ownership Claim Verification (must precede /mcp handler, no auth/redirect)
  const glamaClaimPayload = {
    $schema: "https://glama.ai/mcp/schemas/connector.json",
    claim: process.env.GLAMA_CLAIM_TOKEN?.trim() || "glama_claim_ijLzTp4H0pTFffwDp39SD3rrvN2UYAnO",
  };
  app.get(["/mcp/.well-known/glama.json", "/.well-known/glama.json"], (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).json(glamaClaimPayload);
  });

  // RFC 9728 OAuth Protected Resource metadata for MCP clients probing /.well-known/oauth-*
  const mcpProtectedResourcePayload = () => ({
    resource: `${config.publicBaseUrl}/mcp`,
    authorization_servers: [],
    bearer_methods_supported: ["header"],
    resource_documentation: `${config.publicBaseUrl}/llms.txt`,
    x402: {
      enabled: true,
      network: config.network,
      payTo: config.payTo,
      manifest: `${config.publicBaseUrl}/.well-known/x402.json`,
      note: "BaseGuard MCP uses pay-per-call x402 USDC payments (or optional prepaid X-API-Key header) — no OAuth flow required.",
    },
  });
  app.get(
    ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"],
    (_req: Request, res: Response) => {
      res.setHeader("Cache-Control", "public, max-age=300");
      res.status(200).json(mcpProtectedResourcePayload());
    }
  );
  app.get(
    ["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"],
    (_req: Request, res: Response) => {
      res.setHeader("Cache-Control", "public, max-age=300");
      res.status(404).json({
        error: "OAUTH_NOT_USED",
        message: "BaseGuard MCP does not use OAuth. Use x402 USDC payment or optional X-API-Key header.",
        protectedResourceMetadata: `${config.publicBaseUrl}/.well-known/oauth-protected-resource/mcp`,
        docs: `${config.publicBaseUrl}/llms.txt`,
      });
    }
  );

  // OpenAI ChatGPT Apps / Plugins Domain Verification Challenge
  app.get("/.well-known/openai-apps-challenge", (_req: Request, res: Response) => {
    const token = process.env.OPENAI_APPS_CHALLENGE?.trim();
    if (!token) {
      res.status(404).type("text/plain").send("Not configured");
      return;
    }
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).type("text/plain; charset=utf-8").send(token);
  });

  // Legal & Directory Submission Pages (Privacy, Terms, Refund, Support)
  app.get("/privacy", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(renderPrivacyPolicyHtml());
  });

  app.get("/terms", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(renderTermsOfServiceHtml());
  });

  app.get("/refund", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(renderRefundPolicyHtml());
  });

  app.get("/support", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(renderSupportPageHtml());
  });

  // Zero-PII Rolling Latency Tracker + Live Reliability Proof Surface (/status & /api/v1/status)
  const latencyTracker = new LatencyTracker();
  app.use((_req: Request, res: Response, next: NextFunction) => {
    const startMs = performance.now();
    res.on("finish", () => {
      latencyTracker.record(performance.now() - startMs, res.statusCode);
    });
    next();
  });

  const getReliabilityReport = () =>
    buildReliabilityProofReport({
      latency: latencyTracker.getSnapshot(),
      paymentReconciliation: paymentLedger.getReconciliationReport(),
      creditLiability: creditStore.getLiabilityReport(),
      scoreLedger: scoreLedger.getSummary(10),
    });

  app.get("/api/v1/status", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json(getReliabilityReport());
  });

  app.get("/status", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    res.status(200).send(renderStatusPageHtml(getReliabilityReport()));
  });

  // Shareable Independent Signed Receipt Verifier (/verify-receipt & POST /api/v1/verify-receipt)
  app.get("/verify-receipt", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(renderVerifyReceiptPageHtml(config.publicBaseUrl));
  });

  app.post("/api/v1/verify-receipt", (req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");
    const result = verifyReceiptInput(req.body, attestationSigner.getJwks());
    res.status(result.valid ? 200 : 400).json(result);
  });

  // Unified verifier page + API (Signed Report / SignedReceipt / attestation)
  app.get("/verify", (req: Request, res: Response) => {
    funnelTracker.track("page_view", extractAttributionSource(req), "/verify");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(renderVerifyHtml(config));
  });

  app.post("/api/v1/verify", (req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");
    const candidates = [
      ...Object.keys(paidMicroUsdcMap),
      "/api/v1/report/purchase",
    ].map((endpoint) => ({ endpoint, payTo: config.payTo }));
    const result = verifyAnyInput(req.body, attestationSigner.getJwks(), candidates);
    res.status(result.valid ? 200 : 400).json(result);
  });

  // Spec library index (same site shell)
  app.get("/spec", (req: Request, res: Response) => {
    funnelTracker.track("page_view", extractAttributionSource(req), "/spec");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(renderSpecHtml(config));
  });

  // Verification layer: delegation / alerts / passport / proof / calibration
  const verificationPages: Array<[string, () => string]> = [
    ["/delegation", () => renderDelegationHtml(config)],
    ["/alerts", () => renderAlertsHtml(config)],
    ["/passport", () => renderPassportHtml(config)],
    ["/proof", () => renderProofHtml(config)],
    ["/calibration", () => renderCalibrationHtml(config, scoreLedger.getSummary(10))],
  ];
  for (const [path, render] of verificationPages) {
    app.get(path, (req: Request, res: Response) => {
      funnelTracker.track("page_view", extractAttributionSource(req), path);
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Cache-Control", path === "/calibration" ? "no-store" : "public, max-age=300");
      res.status(200).send(render());
    });
  }

  app.post("/api/v1/delegation/check", (req: Request, res: Response) => {
    const policy = req.body?.policy;
    const proposal = req.body?.proposal;
    if (!policy || typeof policy !== "object" || !proposal || typeof proposal !== "object") {
      res.status(400).json({ error: "INVALID_REQUEST", message: "Provide {policy:{owner,agent,...}, proposal:{to,valueUsd}}." });
      return;
    }
    const decision = evaluateDelegation(policy, proposal);
    const signedReceipt = attestationSigner.signReceipt(
      { kind: "baseguard-delegation-check", policy, proposal, ...decision },
      { subject: String(policy.agent ?? ""), payTo: config.payTo }
    );
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({
      ok: true, ...decision, signedReceipt,
      verifyUrl: `${config.publicBaseUrl}/verify`,
      pricing: { pilot: "$99/mo", perCallPlanned: "$0.01-$0.05 via x402", pilotAccess: "free while measuring demand" },
    });
  });

  app.post("/api/v1/alerts/register", (req: Request, res: Response) => {
    const result = canaryWatchStore.register({
      tokenAddress: String(req.body?.tokenAddress ?? ""),
      chain: typeof req.body?.chain === "string" ? req.body.chain : undefined,
      symbol: typeof req.body?.symbol === "string" ? req.body.symbol : undefined,
      contactEmail: String(req.body?.contactEmail ?? ""),
    });
    if (!result.ok) {
      res.status(400).json({ error: "INVALID_REQUEST", message: result.error });
      return;
    }
    res.setHeader("Cache-Control", "no-store");
    res.status(result.duplicate ? 200 : 201).json({
      ok: true, duplicate: result.duplicate, watch: result.watch,
      pricing: { pilot: "free", paidPlanned: "$19-$49/mo per token via web/USDC" },
      note: "Pilot monitoring is best-effort; detection coverage NOT_MEASURED yet.",
    });
  });

  app.get("/api/v1/passport", (req: Request, res: Response) => {
    const address = typeof req.query.address === "string" ? req.query.address.trim() : "";
    if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
      res.status(400).json({ error: "INVALID_ADDRESS", message: "Provide ?address=0x..." });
      return;
    }
    const summary = scoreLedger.getSummary(200);
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({
      ok: true, address: address.toLowerCase(),
      kind: "evidence-history-not-a-score",
      ledger: {
        totalRecorded: summary.totalRecorded, chainValid: summary.chainValid,
        headHash: summary.headHash, byVerdict: summary.byVerdict,
      },
      calibration: summary.calibrationProgress,
      historyStatus: "NOT_MEASURED",
      note: "Per-address signed reports verify at /verify. Sparse history is labeled NOT_MEASURED, never padded. Due-diligence reports $79-$149 via support@baseguard.xyz.",
    });
  });

  app.post("/api/v1/proof/build", (req: Request, res: Response) => {
    const candidates = [...Object.keys(paidMicroUsdcMap), "/api/v1/report/purchase"]
      .map((endpoint) => ({ endpoint, payTo: config.payTo }));
    const verification = verifyAnyInput(req.body, attestationSigner.getJwks(), candidates);
    const bundleHash = crypto.createHash("sha256")
      .update(JSON.stringify({ input: req.body ?? null, verification }), "utf8").digest("hex");
    res.setHeader("Cache-Control", "no-store");
    res.status(verification.valid ? 200 : 400).json({
      ok: verification.valid, bundleHash, verification,
      builtAt: new Date().toISOString(),
      pricing: { package: "$149", order: "support@baseguard.xyz with bundleHash" },
      note: "Evidence package only. BaseGuard is not an arbitrator and holds no escrow.",
    });
  });

  app.get("/api/v1/calibration", (_req: Request, res: Response) => {
    const summary = scoreLedger.getSummary(10);
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({
      ok: true, calibration: summary.calibrationProgress,
      outcomes: { totalLabeled: summary.outcomes.totalLabeled, byOutcome: summary.outcomes.byOutcome },
      chainValid: summary.chainValid, totalRecorded: summary.totalRecorded,
      metricsStatus: "NOT_MEASURED",
      note: "No Brier/log-loss or accuracy claim before the n=457 labeled sample exists.",
    });
  });

  // Hash-Chained Public Score–Outcome Ledger (HTML, JSON summary, JSON verifier)
  app.get("/ledger", (req: Request, res: Response) => {
    const limitRaw = Number(req.query.limit ?? 50);
    const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(200, Math.floor(limitRaw)) : 50;
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    res.status(200).send(renderLedgerPageHtml(scoreLedger.getSummary(limit)));
  });

  app.get("/alert-history", (_req: Request, res: Response) => {
    const summary = scoreLedger.getSummary(50) as unknown as Record<string, unknown>;
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.status(200).send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Timestamped Alert History — BaseGuard</title><meta name="description" content="Timestamped, hash-chained record of BaseGuard risk alerts and score outcomes. Informational only; no profit guarantee."></head><body><main><h1>Timestamped Alert History</h1><p>BaseGuard records risk scores and alert outcomes in a hash-chained ledger with daily SHA-256 Merkle roots published for independent snapshotting (no external immutable anchor yet, so tamper-evidence holds against previously observed head hashes/roots). Scores recorded before the 2026-12-30 persistence fix were lost on deploy/restart and are not backfilled; the durable record starts from zero after that fix. Calibration progress is reported honestly (target sample n=457).</p><p>Machine-readable record: <a href="/api/v1/ledger">/api/v1/ledger</a> · Chain verification: <a href="/api/v1/ledger/verify">/api/v1/ledger/verify</a> · Human view: <a href="/ledger">/ledger</a> · <a href="/methodology">Methodology</a></p><p>Alerts are informational risk warnings only — no custody, no order routing, no trading bot, no profit guarantee, no personalized investment advice.</p><pre>${JSON.stringify(summary, null, 2).replace(/</g, "&lt;")}</pre><footer>Support: <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a></footer></main></body></html>`);
  });

  app.get("/api/v1/ledger", (req: Request, res: Response) => {
    const limitRaw = Number(req.query.limit ?? 50);
    const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(200, Math.floor(limitRaw)) : 50;
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json(scoreLedger.getSummary(limit));
  });

  app.get("/api/v1/ledger/verify", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json(scoreLedger.verifyChain());
  });

  // Prospective outcome labeling pass (cron): mechanically labels matured
  // score-ledger watch entries per the published outcome spec. Admin-only;
  // intended for a daily cron hitting this endpoint with x-admin-key.
  app.post("/api/v1/ledger/label-outcomes", async (req: Request, res: Response) => {
    const adminExpected = (config.adminApiKey || process.env.ADMIN_API_KEY || "").trim();
    const authHeader = String(req.header("authorization") || "").trim();
    const bearerToken = authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : "";
    const providedAdmin = String(
      req.header("x-admin-key") || req.header("x-admin-secret") || bearerToken || ""
    ).trim();
    const authorized =
      adminExpected.length > 0 &&
      providedAdmin.length === adminExpected.length &&
      crypto.timingSafeEqual(Buffer.from(providedAdmin, "utf8"), Buffer.from(adminExpected, "utf8"));
    if (!authorized) {
      res.status(401).json({ error: "UNAUTHORIZED" });
      return;
    }
    try {
      const report = await runOutcomeLabeling(scoreLedger);
      res.setHeader("Cache-Control", "no-store");
      res.status(200).json({ ok: true, ...report });
    } catch (err) {
      res.status(500).json({
        error: "LABELING_FAILED",
        message: process.env.NODE_ENV === "production"
          ? "Outcome labeling failed"
          : (err instanceof Error ? err.message : String(err)),
      });
    }
  });

  // Standard /health alias for uptime monitors
  app.get("/health", (_req: Request, res: Response) => {
    res.json({
      ok: true,
      service: config.agentName,
      version: config.agentVersion,
      healthEndpoint: "/api/v1/health",
    });
  });

  // Serve raven crest PNG directly on /favicon.ico so browser tabs show the raven instead of legacy B icon
  app.get("/favicon.ico", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "image/png");
    res.setHeader("Cache-Control", "public, max-age=86400");
    res.status(200).send(RAVEN_LOGO_PNG);
  });

  // Guide AI bots & crawlers that probe paid endpoints with GET instead of POST
  const paidGetDescriptors: Array<{
    path: string;
    priceUsd: string;
    exampleBody: Record<string, unknown>;
  }> = [
    {
      path: PAID_ENDPOINT_PATH,
      priceUsd: config.priceUsd,
      exampleBody: { address: config.networkMeta.usdcAddress, chain: config.network },
    },
    {
      path: COMPLIANCE_ENDPOINT_PATH,
      priceUsd: config.compliancePriceUsd,
      exampleBody: { address: config.networkMeta.usdcAddress, chain: config.network },
    },
    {
      path: DEEP_ENDPOINT_PATH,
      priceUsd: config.deepPriceUsd,
      exampleBody: { address: config.networkMeta.usdcAddress, chain: config.network },
    },
    {
      path: BATCH_ENDPOINT_PATH,
      priceUsd: config.batchPriceUsd,
      exampleBody: {
        addresses: [config.networkMeta.usdcAddress, "0x4200000000000000000000000000000000000006"],
        chain: config.network,
      },
    },
    {
      path: TX_FIREWALL_PATH,
      priceUsd: config.txFirewallPriceUsd,
      exampleBody: {
        to: config.networkMeta.usdcAddress,
        data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000deadffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        chain: config.network,
      },
    },
    {
      path: LAUNCH_RADAR_PATH,
      priceUsd: config.launchRadarPriceUsd,
      exampleBody: { limit: 5, minLiquidityUsd: 5000 },
    },
    {
      path: X402_TRUST_PATH,
      priceUsd: "$0.005",
      exampleBody: { url: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`, method: "POST" },
    },
    {
      path: CLEAN_EXTRACT_PATH,
      priceUsd: "$0.005",
      exampleBody: { url: `${config.publicBaseUrl}/docs`, maxChars: 8000 },
    },
    {
      path: WALLET_ALPHA_PATH,
      priceUsd: config.walletAlphaPriceUsd,
      exampleBody: { address: config.payTo, chain: config.network },
    },
    {
      path: QUICK_VET_PATH,
      priceUsd: "$0.003",
      exampleBody: { address: config.networkMeta.usdcAddress, chain: config.network },
    },
    {
      path: BASE_GAS_ORACLE_PATH,
      priceUsd: "$0.002",
      exampleBody: { chain: config.network },
    },
    {
      path: URL_PHISHING_PATH,
      priceUsd: "$0.005",
      exampleBody: { url: config.publicBaseUrl },
    },
    {
      path: LIVE_TOKEN_PRICE_PATH,
      priceUsd: "$0.002",
      exampleBody: { address: config.networkMeta.usdcAddress, chain: config.network },
    },
    {
      path: PREDICTION_ODDS_PATH,
      priceUsd: "$0.003",
      exampleBody: { query: "bitcoin", limit: 5 },
    },
    {
      path: BASENAME_RESOLVE_PATH,
      priceUsd: "$0.001",
      exampleBody: { query: "jesse.base.eth" },
    },
    {
      path: DEX_LIQUIDITY_QUOTE_PATH,
      priceUsd: "$0.002",
      exampleBody: { tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 1000, chain: config.network },
    },
    {
      path: WHALE_FLOW_SIGNAL_PATH,
      priceUsd: "$0.003",
      exampleBody: { tokenAddress: "0x4200000000000000000000000000000000000006", chain: config.network },
    },
    {
      path: ARB_SPREAD_SCANNER_PATH,
      priceUsd: config.arbSpreadScannerPriceUsd,
      exampleBody: {
        tokenAddress: "0x4200000000000000000000000000000000000006",
        tradeSizeUsd: 5000,
        chain: config.network,
      },
    },
    {
      path: WEB_EXTRACT_MD_PATH,
      priceUsd: "$0.002",
      exampleBody: { url: `${config.publicBaseUrl}/docs`, maxChars: 12000, includeLinks: true },
    },
    {
      path: BASE_RPC_READ_PATH,
      priceUsd: "$0.001",
      exampleBody: { method: "eth_blockNumber", params: [], chain: config.network },
    },
    {
      path: DEFI_YIELD_RADAR_PATH,
      priceUsd: "$0.004",
      exampleBody: { chain: "Base", minTvlUsd: 100000, stablecoinOnly: false, limit: 10 },
    },
    {
      path: ARB_SIMULATE_PATH,
      priceUsd: "$0.001",
      exampleBody: {
        loanToken: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        midToken: "0x4200000000000000000000000000000000000006",
        flashLoanAmountWei: "1000000000",
        router1: "0x2626664c2603336E57B271c5C0b26F421741e481",
        router2: "0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5",
      },
    },
    {
      path: SOLANA_TOKEN_AUDIT_PATH,
      priceUsd: "$0.004",
      exampleBody: { mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" },
    },
    {
      path: AGENT_WEB_SEARCH_PATH,
      priceUsd: "$0.003",
      exampleBody: { query: "Base mainnet x402 protocol", maxResults: 5 },
    },
    {
      path: PDF_TO_MARKDOWN_PATH,
      priceUsd: "$0.003",
      exampleBody: { url: "https://bitcoin.org/bitcoin.pdf", maxChars: 6000 },
    },
    {
      path: LLM_CHAT_PATH,
      priceUsd: LLM_CHAT_PRICE_USD,
      exampleBody: {
        model: "deepseek-chat",
        messages: [{ role: "user", content: "Summarize Base x402 benefits in 1 sentence." }],
      },
    },
    {
      path: PRE_TRADE_BUNDLE_PATH,
      priceUsd: PRE_TRADE_BUNDLE_PRICE_USD,
      exampleBody: {
        address: config.networkMeta.usdcAddress,
        chain: config.network,
        tradeSizeUsd: 1000,
      },
    },
    {
      path: POLYMARKET_ARB_DETECTOR_PATH,
      priceUsd: POLYMARKET_ARB_DETECTOR_PRICE_USD,
      exampleBody: {
        query: "bitcoin",
        minLiquidityUsd: 5000,
        minEdgePct: 0.2,
        limit: 15,
      },
    },
    {
      path: PERP_LIQUIDATION_RADAR_PATH,
      priceUsd: PERP_LIQUIDATION_RADAR_PRICE_USD,
      exampleBody: {
        symbols: ["BTC", "ETH", "SOL", "DOGE"],
        minRiskScore: 0,
      },
    },
    {
      path: MEV_SLIPPAGE_SIMULATOR_PATH,
      priceUsd: MEV_SLIPPAGE_SIMULATOR_PRICE_USD,
      exampleBody: {
        tokenAddress: config.networkMeta.usdcAddress,
        tradeSizeUsd: 25000,
        chain: "base",
        side: "buy",
        maxSlippageBps: 100,
      },
    },
    {
      path: SMART_MONEY_PNL_PATH,
      priceUsd: SMART_MONEY_PNL_PRICE_USD,
      exampleBody: {
        wallet: config.payTo,
        chain: "base",
      },
    },
    {
      path: CRYPTO_CATALYST_SIGNAL_PATH,
      priceUsd: CRYPTO_CATALYST_SIGNAL_PRICE_USD,
      exampleBody: {
        symbol: "BTC",
        limit: 8,
      },
    },
    {
      path: SIGNED_COMPLIANCE_CERTIFICATE_PATH,
      priceUsd: SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD,
      exampleBody: {
        wallet: config.payTo,
        chain: "base",
        purpose: "TREASURY_SETTLEMENT",
      },
    },
    {
      path: SIGNED_PRICE_ATTESTATION_PATH,
      priceUsd: SIGNED_PRICE_ATTESTATION_PRICE_USD,
      exampleBody: {
        symbol: "BTC",
      },
    },
    ...UTILITY_AI_SPECS.filter((s) => s.method === "POST").map((s) => ({
      path: s.path,
      priceUsd: s.priceUsd,
      exampleBody: s.bazaarSampleBody ?? {},
    })),
  ];
  for (const ep of paidGetDescriptors) {
    app.get(ep.path, (_req: Request, res: Response) => {
      res.setHeader("Allow", "POST");
      res.status(405).json({
        error: "METHOD_NOT_ALLOWED",
        message: `Use HTTP POST on ${ep.path} to receive HTTP 402 x402 payment terms (${ep.priceUsd} USDC on ${config.network}, or ETH/WETH via X-PAYMENT-ETH-TX).`,
        requiredMethod: "POST",
        endpoint: `${config.publicBaseUrl}${ep.path}`,
        priceUsd: ep.priceUsd,
        network: config.network,
        payTo: config.payTo,
        paymentRails: ["X-PAYMENT (x402 USDC EIP-3009)", "X-PAYMENT-ETH-TX (Base ETH/WETH tx hash)"],
        exampleRequestBody: ep.exampleBody,
        agentDocs: `${config.publicBaseUrl}/llms.txt`,
      });
    });
  }

  // RSS/Atom XML feed for continuous crawler & AI search engine re-indexing
  app.get("/feed.xml", (_req: Request, res: Response) => {
    const items = recentFeed.list(20);
    const updated = new Date().toISOString();
    const entries = items
      .map(
        (item) => `  <entry>
    <id>${config.publicBaseUrl}/token/${item.address}</id>
    <title>${item.symbol || item.address} on Base — ${item.verdict} (${item.riskScore}/100)</title>
    <link href="${config.publicBaseUrl}/token/${item.address}" />
    <updated>${item.auditedAt}</updated>
    <summary>BaseGuard x402 risk verdict for ${item.address} (${item.chain}): ${item.verdict}, score ${item.riskScore}/100, EIP-1967 proxy: ${item.isUpgradeableProxy}.</summary>
  </entry>`
      )
      .join("\n");
    res.setHeader("Content-Type", "application/atom+xml; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(`<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>BaseGuard x402 — Live Base Token Security Audits</title>
  <id>${config.publicBaseUrl}/feed.xml</id>
  <link href="${config.publicBaseUrl}/feed.xml" rel="self" />
  <link href="${config.publicBaseUrl}/" />
  <updated>${updated}</updated>
${entries}
</feed>
`);
  });

  app.get("/robots.txt", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.send(buildRobotsTxt(config));
  });

  app.get("/sitemap.xml", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "application/xml; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.send(buildSitemapXml(config));
  });

  app.get("/feed/recent", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=30");
    res.json({
      service: config.agentName,
      network: config.network,
      description:
        "Live summary feed of recently audited Base tokens. Call the x402 paid endpoints for full bytecode, proxy implementation, DEX liquidity, and SHA-256 attested audits.",
      recentAudits: recentFeed.list(20),
      paidEndpoints: {
        standard: { path: PAID_ENDPOINT_PATH, priceUsd: config.priceUsd },
        walletCompliance: { path: COMPLIANCE_ENDPOINT_PATH, priceUsd: config.compliancePriceUsd },
        deepHoneypot: { path: DEEP_ENDPOINT_PATH, priceUsd: config.deepPriceUsd },
        batchUpTo10: { path: BATCH_ENDPOINT_PATH, priceUsd: config.batchPriceUsd },
      },
      agentDocs: `${config.publicBaseUrl}/llms.txt`,
    });
  });

  app.get("/baseguard-indexnow-key-2026.txt", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.send("baseguard-indexnow-key-2026");
  });

  // IndexNow key file (32-char hex). IndexNow fetches /<key>.txt to verify host ownership.
  app.get("/56f5bd3cb70cadebf583f04b45a066a5.txt", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=86400");
    res.status(200).send("56f5bd3cb70cadebf583f04b45a066a5");
  });

  // Agent Economy Report domain ownership verification (re-checked daily)
  app.get("/.well-known/agenteconomy-verify.txt", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.status(200).send("aer-62ce7742a0299ea3a33e028f8ad3694c\n");
  });

  // RFC 9116 Standard Security Disclosure File (increases automated trust score)
  app.get("/.well-known/security.txt", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=86400");
    res.send(
      [
        `Contact: mailto:support@baseguard.xyz`,
        `Canonical: ${config.publicBaseUrl}/.well-known/security.txt`,
        `Policy: ${config.publicBaseUrl}/trust`,
        `Preferred-Languages: en`,
        `Expires: 2027-12-31T23:59:59.000Z`,
      ].join("\n") + "\n"
    );
  });

  app.get("/security", (_req: Request, res: Response) => {
    res.redirect(302, "/security-audit");
  });

  app.get(["/trust", "/trust.md"], (req: Request, res: Response) => {
    if (wantsMarkdown(req)) {
      sendMarkdown(res, renderTrustMarkdown(config), "public, max-age=300");
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Vary", "Accept");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderTrustHtml(config));
  });

  app.get("/install", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderInstallHtml(config));
  });

  app.get("/install.sh", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/x-shellscript; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(buildInstallScript(config));
  });

  app.get("/skill.md", (_req: Request, res: Response) => {
    sendMarkdown(res, buildSkillMarkdown(config), "public, max-age=300");
  });

  app.get(["/benchmarks", "/benchmarks.md"], (req: Request, res: Response) => {
    const payload = {
      config,
      metrics: metrics.getSummary(),
      cacheStats: cache.getStats(),
      uptimeSeconds: Math.floor((Date.now() - bootTime) / 1000),
    };
    if (wantsMarkdown(req)) {
      sendMarkdown(res, renderBenchmarksMarkdown(payload), "public, max-age=30");
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Vary", "Accept");
    res.setHeader("Cache-Control", "public, max-age=30");
    res.send(renderBenchmarksHtml(payload));
  });

  app.get("/api/v1/benchmarks.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=30");
    res.json(
      buildBenchmarksJson({
        config,
        metrics: metrics.getSummary(),
        cacheStats: cache.getStats(),
        uptimeSeconds: Math.floor((Date.now() - bootTime) / 1000),
      })
    );
  });

  app.get(["/guides", "/guides.md"], (req: Request, res: Response) => {
    if (wantsMarkdown(req)) {
      sendMarkdown(res, renderGuidesIndexMarkdown(config), "public, max-age=300");
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Vary", "Accept");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderGuidesIndexHtml(config));
  });

  app.get("/guides/:slug", (req: Request, res: Response) => {
    const rawSlug = Array.isArray(req.params.slug) ? req.params.slug[0] : req.params.slug;
    const isMdExt = rawSlug.toLowerCase().endsWith(".md");
    const slug = isMdExt ? rawSlug.slice(0, -3) : rawSlug;
    const guide = findGeoGuide(slug);
    if (!guide) {
      res.status(404).send("Guide not found. Visit /guides for all technical guides.");
      return;
    }
    if (isMdExt || wantsMarkdown(req)) {
      sendMarkdown(res, renderGeoGuideMarkdown(config, guide), "public, max-age=300");
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Vary", "Accept");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderGeoGuideHtml(config, guide));
  });

  // Automated Live Weekly Base Threat & Honeypot Report (HTML + Markdown + JSON)
  app.get("/api/v1/weekly-report.json", async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const report = await getWeeklyBaseThreatReport(config);
      res.setHeader("Cache-Control", "public, max-age=1800");
      res.json(report);
    } catch (err) {
      next(err);
    }
  });

  app.get(
    ["/research/weekly-base-threat-report", "/research/weekly-base-threat-report.md"],
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const report = await getWeeklyBaseThreatReport(config);
        const isMdExt = req.path.toLowerCase().endsWith(".md");
        if (isMdExt || wantsMarkdown(req)) {
          sendMarkdown(res, renderWeeklyReportMarkdown(report, config), "public, max-age=1800");
          return;
        }
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        res.setHeader("Vary", "Accept");
        res.setHeader("Cache-Control", "public, max-age=1800");
        res.send(renderWeeklyReportHtml(report, config));
      } catch (err) {
        next(err);
      }
    }
  );

  // Scientific GEO Research Blog (/research, /research/:slug, .md negotiation & /feed.json)
  app.get(["/research", "/research.md"], (req: Request, res: Response) => {
    if (wantsMarkdown(req)) {
      sendMarkdown(res, renderResearchIndexMarkdown(config), "public, max-age=300");
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Vary", "Accept");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderResearchIndexHtml(config));
  });

  app.get("/research/:slug", (req: Request, res: Response) => {
    const rawSlug = Array.isArray(req.params.slug) ? req.params.slug[0] : req.params.slug;
    const isMdExt = rawSlug.toLowerCase().endsWith(".md");
    const slug = isMdExt ? rawSlug.slice(0, -3) : rawSlug;
    const article = findResearchArticle(slug);
    if (!article) {
      res.status(404).send("Research article not found. Visit /research for all technical papers.");
      return;
    }
    if (isMdExt || wantsMarkdown(req)) {
      sendMarkdown(res, renderResearchArticleMarkdown(config, article), "public, max-age=300");
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Vary", "Accept");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderResearchArticleHtml(config, article));
  });

  app.get("/feed.json", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "application/feed+json; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildResearchJsonFeed(config));
  });

  // Remote HTTP JSON-RPC 2.0 MCP Endpoint (zero-install discovery for Claude, Cursor, Windsurf & AI agents)
  app.get("/mcp", (_req: Request, res: Response) => {
    res.json({
      protocol: "mcp",
      transport: "http-jsonrpc",
      endpoint: `${config.publicBaseUrl}/mcp`,
      serverInfo: { name: "baseguard-x402-oracle", version: config.agentVersion },
      tools: [
        "get_oracle_status",
        "preview_token_audit",
        "audit_token_risk",
        "wallet_compliance_check",
        "deep_honeypot_audit",
        "batch_risk_audit",
        "tx_firewall",
        "launch_radar",
        "x402_trust_check",
        "clean_extract",
        "wallet_alpha_profile",
        "quick_vet",
        "base_gas_oracle",
        "url_phishing_check",
        "live_token_price",
        "prediction_market_odds",
      ],
      paymentProtocol: "x402",
      docs: `${config.publicBaseUrl}/llms.txt`,
    });
  });

  type McpRes = { status: (code: number) => McpRes; json: (body: unknown) => unknown };
  const MCP_PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
  const handleMcpSingle = async (
    req: {
      body: unknown;
      headers?: Record<string, string | string[] | undefined>;
      clientIp?: string;
      localPort?: number;
    },
    res: McpRes
  ): Promise<void> => {
    const rpc = req.body as {
      jsonrpc?: string;
      id?: string | number | null;
      method?: string;
      params?: { name?: string; arguments?: Record<string, unknown> };
    };
    const id = rpc?.id ?? null;

    if (rpc?.method === "initialize") {
      res.json({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "baseguard-x402-oracle", version: config.agentVersion },
        },
      });
      return;
    }

    if (rpc?.method === "tools/list") {
      const ACRONYMS: Record<string, string> = {
        mcp: "MCP",
        x402: "x402",
        dex: "DEX",
        cex: "CEX",
        mev: "MEV",
        rpc: "RPC",
        url: "URL",
        pdf: "PDF",
        llm: "LLM",
        pnl: "PnL",
        defi: "DeFi",
        tx: "Tx",
        arb: "Arb",
        md: "Markdown",
        perp: "Perp",
      };
      const deriveToolTitle = (name: string): string =>
        name
          .split("_")
          .filter(Boolean)
          .map((part) => {
            const lower = part.toLowerCase();
            if (lower in ACRONYMS) return ACRONYMS[lower];
            return part.charAt(0).toUpperCase() + part.slice(1);
          })
          .join(" ");

      const MUTATING_TOOL_RE = /^(create|delete|remove|update|submit|topup|claim|revoke|register)_/i;

      const buildToolOutputSchema = (name: string): Record<string, unknown> => {
        if (name === "get_oracle_status") {
          return {
            type: "object",
            properties: {
              status: { type: "string", description: "Oracle health status (ok)" },
              network: { type: "string", description: "Active Base network" },
              payTo: { type: "string", description: "Verified USDC settlement address" },
              pricing: { type: "object", additionalProperties: true },
            },
            required: ["status", "network", "payTo"],
            additionalProperties: true,
          };
        }
        if (name === "preview_token_audit") {
          return {
            type: "object",
            properties: {
              address: { type: "string", description: "Normalized 0x contract address" },
              unlockStandardAudit: { type: "object", additionalProperties: true },
              unlockDeepHoneypot: { type: "object", additionalProperties: true },
            },
            required: ["address"],
            additionalProperties: true,
          };
        }
        if (name === "mcp_security_eval") {
          return {
            type: "object",
            properties: {
              evalId: { type: "string" },
              service: { type: "string" },
              targetUrl: { type: "string" },
              overallScore: { type: "number", minimum: 0, maximum: 100 },
              grade: { type: "string", enum: ["A+", "A", "B", "C", "D", "F"] },
              pillarScores: { type: "object", additionalProperties: true },
              findings: { type: "array", items: { type: "object", additionalProperties: true } },
              ed25519Attestation: { type: "object", additionalProperties: true },
            },
            additionalProperties: true,
          };
        }
        return {
          type: "object",
          properties: {
            schemaVersion: { type: "string", description: "Response schema version" },
            status: { type: "number", description: "HTTP status code (200 settled or 402 payment required)" },
            verdict: { type: "string", description: "Deterministic risk or signal verdict when applicable" },
            risk: { type: "object", additionalProperties: true },
            ed25519Attestation: { type: "object", additionalProperties: true },
          },
          additionalProperties: true,
        };
      };

      const rawTools: Array<{
        name: string;
        title?: string;
        description: string;
        inputSchema: Record<string, unknown>;
        outputSchema?: Record<string, unknown>;
        annotations?: {
          readOnlyHint: boolean;
          destructiveHint: boolean;
          idempotentHint: boolean;
          openWorldHint: boolean;
        };
      }> = [
            {
              name: "get_oracle_status",
              description: "USE FIRST (Free) to check BaseGuard live status, Base network, USDC/ETH pricing, and cache hit rate. Example args: {}.",
              inputSchema: { type: "object", properties: {}, examples: [{}] },
            },
            {
              name: "preview_token_audit",
              description: `USE BEFORE paying (Free) to validate a Base 0x address and get exact x402 unlock terms. Example args: {"address":"${config.networkMeta.usdcAddress}"}.`,
              inputSchema: {
                type: "object",
                required: ["address"],
                properties: {
                  address: { type: "string", description: "0x-prefixed 40-hex Base contract address" },
                },
                examples: [{ address: config.networkMeta.usdcAddress }],
              },
            },
            {
              name: "audit_token_risk",
              description: `USE BEFORE a single Base ERC-20 token swap or approval (${config.priceUsd} USDC via x402, Paid-on-Proof: HTTP 400/503 charges $0, Idempotency-Key supported). Scans bytecode opcodes, EIP-1967 proxy implementation, ownership/mint risks & gasShield. Returns {riskScore, verdict, tokenMetadata, securitySignals, attestation}. Boundaries: use preview_token_audit for a free preview, deep_honeypot_audit for live swap simulation, or batch_risk_audit for 2-10 tokens.`,
              inputSchema: {
                type: "object",
                required: ["address"],
                properties: {
                  address: { type: "string", description: "0x-prefixed 40-hex Base ERC-20 token contract address" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS], default: "base", description: "Target EVM chain: base (default), ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world, or base-sepolia" },
                },
                examples: [{ address: config.networkMeta.usdcAddress, chain: config.network }],
              },
            },
            {
              name: "deep_honeypot_audit",
              description: `USE BEFORE high-value swaps or new-token snipes (${config.deepPriceUsd} USDC via x402 POST ${config.publicBaseUrl}${DEEP_ENDPOINT_PATH}). Runs live eth_call transfer simulation, Uniswap/Aerodrome reserves, flashloan trap & 6-layer consensus. Example: {"address":"${config.networkMeta.usdcAddress}","chain":"${config.network}"}.`,
              inputSchema: {
                type: "object",
                required: ["address"],
                properties: {
                  address: { type: "string", description: "Base ERC-20 contract address" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS], description: "Target EVM chain (base, ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world, base-sepolia)" },
                },
                examples: [{ address: config.networkMeta.usdcAddress, chain: config.network }],
              },
            },
            {
              name: "batch_risk_audit",
              description: `USE WHEN screening 1 to 10 Base ERC-20 tokens in parallel (${config.batchPriceUsd} USDC via x402, 20% batch discount, Paid-on-Proof: HTTP 400/503 charges $0). Returns {results: [{address, riskScore, verdict, securitySignals}], summary, attestation}. Boundaries: for a single token use audit_token_risk; for full swap-simulation honeypot testing use deep_honeypot_audit.`,
              inputSchema: {
                type: "object",
                required: ["addresses"],
                properties: {
                  addresses: {
                    type: "array",
                    items: { type: "string", description: "0x-prefixed Base ERC-20 contract address" },
                    minItems: 1,
                    maxItems: 10,
                    description: "Array of 1 to 10 unique Base ERC-20 contract addresses to audit in parallel",
                  },
                },
                examples: [
                  { addresses: [config.networkMeta.usdcAddress, "0x4200000000000000000000000000000000000006"] },
                ],
              },
            },
            {
              name: "wallet_compliance_check",
              description: `USE BEFORE paying or interacting with an unknown wallet (${config.compliancePriceUsd} USDC via x402 POST ${config.publicBaseUrl}${COMPLIANCE_ENDPOINT_PATH}). Screens OFAC sanctions, mixers & phishing. Example: {"address":"${config.payTo}","chain":"${config.network}"}.`,
              inputSchema: {
                type: "object",
                required: ["address"],
                properties: {
                  address: { type: "string", description: "Base EVM wallet address" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                },
                examples: [{ address: config.payTo, chain: config.network }],
              },
            },
            {
              name: "tx_firewall",
              description: `USE BEFORE signing any Base transaction calldata (${config.txFirewallPriceUsd} USDC via x402 POST ${config.publicBaseUrl}${TX_FIREWALL_PATH}). Blocks approve(MAX_UINT256)/setApprovalForAll drainers and simulates eth_call reverts. Example: {"to":"${config.networkMeta.usdcAddress}","data":"0x095ea7b3..."}.`,
              inputSchema: {
                type: "object",
                required: ["to", "data"],
                properties: {
                  from: { type: "string", description: "Optional signer address for eth_call simulation" },
                  to: { type: "string", description: "Target contract address" },
                  data: { type: "string", description: "0x-prefixed hex calldata" },
                  valueWei: { type: "string", description: "Optional wei value" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                },
                examples: [
                  {
                    to: config.networkMeta.usdcAddress,
                    data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000deadffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    chain: config.network,
                  },
                ],
              },
            },
            {
              name: "launch_radar",
              description: `USE WHEN discovering newly launched EVM DEX token pairs across Base, Ethereum, BNB Chain, Arbitrum, Polygon, Optimism, Avalanche, or all 9 EVM mainnets filtered by minimum USD pool liquidity (${config.launchRadarPriceUsd} USDC via x402, Paid-on-Proof: HTTP 503 charges $0). Returns {chain, chainId, chainsScanned, tokens: [{address, chain, symbol, name, dex, priceUsd, liquidityUsd, volume24hUsd, flashloanTrapRisk, safetyVerdict}], count}. Boundaries: for Solana new pairs use solana_newpairs_alpha; to deep-audit a specific discovered token use deep_honeypot_audit.`,
              inputSchema: {
                type: "object",
                properties: {
                  limit: { type: "number", minimum: 1, maximum: 10, default: 5, description: "Maximum number of newly launched EVM token pairs to return (1-10, default 5)" },
                  minLiquidityUsd: { type: "number", minimum: 0, default: 10000, description: "Minimum DEX pool liquidity threshold in USD to filter out dust pools (default 10000)" },
                  chain: {
                    type: "string",
                    enum: ["base", "ethereum", "bsc", "arbitrum", "polygon", "optimism", "avalanche", "monad", "world", "all"],
                    default: "base",
                    description: "Target EVM mainnet or 'all' for all 9 EVM mainnets (aliases eth, bnb, arb, matic, op, avax accepted; default 'base')",
                  },
                },
                examples: [
                  { limit: 5, minLiquidityUsd: 10000, chain: "base" },
                  { limit: 5, minLiquidityUsd: 10000, chain: "all" },
                ],
              },
            },
            {
              name: "x402_trust_check",
              description: `USE BEFORE paying a third-party x402 API ($0.005 USDC via x402 POST ${config.publicBaseUrl}${X402_TRUST_PATH}). Verifies HTTP 402 schema, liveness & payTo sanctions with DNS-rebinding SSRF defense. Example: {"url":"${config.publicBaseUrl}${PAID_ENDPOINT_PATH}","method":"POST"}.`,
              inputSchema: {
                type: "object",
                required: ["url"],
                properties: {
                  url: { type: "string", description: "Public https:// URL to verify" },
                  method: { type: "string", enum: ["GET", "POST"] },
                },
                examples: [{ url: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`, method: "POST" }],
              },
            },
            {
              name: "clean_extract",
              description: `USE WHEN extracting sanitized plain text from an untrusted external web page with prompt-injection screening ($0.005 USDC via x402, Paid-on-Proof: private/SSRF URLs return HTTP 400 and upstream fetch failures return HTTP 503 with $0 charged). Truncates cleanly at maxChars (setting truncated=true). Returns {safeDelimitedContent, truncated, metadata, promptInjectionSignals, tokenSavings}. Boundaries: for Markdown with preserved links use web_extract_md; for PDF documents use pdf_to_markdown.`,
              inputSchema: {
                type: "object",
                required: ["url"],
                properties: {
                  url: { type: "string", description: "Public http(s):// URL to fetch and sanitize (private/loopback/metadata hosts are blocked pre-settlement)" },
                  maxChars: { type: "number", minimum: 500, maximum: 25000, default: 6000, description: "Character cap for extracted content (500-25000, default 6000); content exceeding this limit is truncated" },
                },
                examples: [{ url: `${config.publicBaseUrl}/docs`, maxChars: 6000 }],
              },
            },
            {
              name: "wallet_alpha_profile",
              description: `USE BEFORE copy-trading or classifying a Base wallet (${config.walletAlphaPriceUsd} USDC via x402 POST ${config.publicBaseUrl}${WALLET_ALPHA_PATH}). Returns whale/smart-account/fresh/illicit tier, ETH & USDC balances, and nonce. Example: {"address":"${config.payTo}","chain":"${config.network}"}.`,
              inputSchema: {
                type: "object",
                required: ["address"],
                properties: {
                  address: { type: "string", description: "Base EVM wallet address" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                },
                examples: [{ address: config.payTo, chain: config.network }],
              },
            },
            {
              name: "quick_vet",
              description: `USE FOR ultra-cheap pre-trade token screening ($0.003 USDC via x402 POST ${config.publicBaseUrl}${QUICK_VET_PATH}). Instant ALLOW/CAUTION/BLOCK verdict + proxy/blacklist flags. Free sample: GET ${config.publicBaseUrl}/api/v1/samples. Example: {"address":"${config.networkMeta.usdcAddress}","chain":"${config.network}"}.`,
              inputSchema: {
                type: "object",
                required: ["address"],
                properties: {
                  address: { type: "string", description: "Base ERC-20 token contract address" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                },
                examples: [{ address: config.networkMeta.usdcAddress, chain: config.network }],
              },
            },
            {
              name: "base_gas_oracle",
              description: `USE BEFORE submitting a Base transaction to check live EIP-1559 fee conditions ($0.002 USDC via x402, Paid-on-Proof: RPC failure returns HTTP 503 with $0 charged). Returns {chain, baseFeeGwei, maxFeePerGasGwei, priorityFeeGwei, congestionLevel, estimatedSwapCostUsd, blockNumber}. Boundaries: for arbitrary contract state reads use base_rpc_read; for swap price impact use dex_liquidity_quote.`,
              inputSchema: {
                type: "object",
                properties: {
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS], default: "base", description: "Target EVM chain: base (default), ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world, or base-sepolia" },
                },
                examples: [{ chain: config.network }],
              },
            },
            {
              name: "url_phishing_check",
              description: `USE BEFORE connecting a wallet or clicking a Web3 dApp URL ($0.005 USDC via x402 POST ${config.publicBaseUrl}${URL_PHISHING_PATH}). Screens HTTPS/HSTS/CSP, homograph brand spoofing & wallet-drainer scripts. Example: {"url":"${config.publicBaseUrl}"}.`,
              inputSchema: {
                type: "object",
                required: ["url"],
                properties: {
                  url: { type: "string", description: "Public http(s) dApp URL to verify" },
                },
                examples: [{ url: config.publicBaseUrl }],
              },
            },
            {
              name: "live_token_price",
              description: `USE WHEN fetching real-time Base token USD price, 24h change, volume & deepest DEX liquidity ($0.002 USDC via x402 POST ${config.publicBaseUrl}${LIVE_TOKEN_PRICE_PATH}). Example: {"address":"${config.networkMeta.usdcAddress}","chain":"${config.network}"}.`,
              inputSchema: {
                type: "object",
                required: ["address"],
                properties: {
                  address: { type: "string", description: "Base ERC-20 token contract address" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                },
                examples: [{ address: config.networkMeta.usdcAddress, chain: config.network }],
              },
            },
            {
              name: "prediction_market_odds",
              description: `USE WHEN checking live prediction market implied probabilities, yes/no odds & 24h volume ($0.003 USDC via x402 POST ${config.publicBaseUrl}${PREDICTION_ODDS_PATH}). Example: {"query":"bitcoin","limit":5}.`,
              inputSchema: {
                type: "object",
                properties: {
                  query: { type: "string", description: "Optional topic keyword filter" },
                  limit: { type: "number", minimum: 1, maximum: 10 },
                },
                examples: [{ query: "bitcoin", limit: 5 }],
              },
            },
            {
              name: "basename_resolve",
              description: `USE WHEN resolving a .base.eth basename to a 0x address or reverse-resolving a 0x address to its .base.eth name via Base L2Resolver ($0.001 USDC via x402 POST ${config.publicBaseUrl}${BASENAME_RESOLVE_PATH}). Example: {"query":"jesse.base.eth"}.`,
              inputSchema: {
                type: "object",
                required: ["query"],
                properties: {
                  query: { type: "string", description: "A .base.eth basename or 0x... 40-hex EVM address" },
                },
                examples: [{ query: "jesse.base.eth" }],
              },
            },
            {
              name: "dex_liquidity_quote",
              description: `USE BEFORE executing a Base DEX swap to estimate pool depth, slippage (bps), price impact %, and execution risk ($0.002 USDC via x402 POST ${config.publicBaseUrl}${DEX_LIQUIDITY_QUOTE_PATH}). Example: {"tokenAddress":"0x4200000000000000000000000000000000000006","tradeSizeUsd":1000}.`,
              inputSchema: {
                type: "object",
                required: ["tokenAddress"],
                properties: {
                  tokenAddress: { type: "string", description: "Base ERC-20 token contract address" },
                  tradeSizeUsd: { type: "number", minimum: 1, maximum: 10000000, default: 1000 },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                },
                examples: [{ tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 1000 }],
              },
            },
            {
              name: "whale_flow_signal",
              description: `USE WHEN analyzing real-time Base token buy/sell order-flow pressure, volume-to-liquidity velocity, and accumulation vs distribution signals ($0.003 USDC via x402, Paid-on-Proof: HTTP 400/503 charges $0). Returns {signal, buySellRatio, volumeToLiquidityRatio, whalePressureScore, dataAgeMs, attestation}. Boundaries: for individual wallet PnL history use smart_money_pnl; for swap slippage estimation use dex_liquidity_quote.`,
              inputSchema: {
                type: "object",
                required: ["tokenAddress"],
                properties: {
                  tokenAddress: { type: "string", description: "0x-prefixed 40-hex Base ERC-20 token contract address to analyze" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS], default: "base", description: "Target EVM chain: base (default), ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world, or base-sepolia" },
                },
                examples: [{ tokenAddress: "0x4200000000000000000000000000000000000006" }],
              },
            },
            {
              name: "arb_spread_scanner",
              description: `USE WHEN hunting cross-DEX Base arbitrage spreads and generating a Morpho Blue 0%-fee flashloan cost simulation data. Input: {tokenAddress, tradeSizeUsd?, chain?}. Output: {bestBuy, bestSell, grossSpreadBps, estimatedNetProfitUsd, actionable, executionBlueprint, ed25519Attestation}. Latency ~220ms. Cost: ${config.arbSpreadScannerPriceUsd} USDC.`,
              inputSchema: {
                type: "object",
                required: ["tokenAddress"],
                properties: {
                  tokenAddress: { type: "string", description: "Base ERC-20 token contract address" },
                  tradeSizeUsd: { type: "number", minimum: 100, maximum: 1000000, default: 5000 },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                },
                examples: [{ tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 5000 }],
              },
            },
            {
              name: "web_extract_md",
              description: `USE WHEN reading web pages or docs to fetch any public URL and convert it into clean LLM-ready Markdown with headings, hyperlinks, token-savings stats, and prompt-injection defense. Input: {url, maxChars?, includeLinks?}. Output: {markdown, links, metadata, tokenSavings, promptInjectionSignals, ed25519Attestation}. Latency ~350ms. Cost: $0.002 USDC.`,
              inputSchema: {
                type: "object",
                required: ["url"],
                properties: {
                  url: { type: "string", description: "Public http(s) URL to extract as Markdown" },
                  maxChars: { type: "number", minimum: 500, maximum: 40000, default: 12000 },
                  includeLinks: { type: "boolean", default: true },
                },
                examples: [{ url: `${config.publicBaseUrl}/docs`, maxChars: 12000 }],
              },
            },
            {
              name: "base_rpc_read",
              description: `USE WHEN querying live Base chain state via read-only JSON-RPC (eth_blockNumber, eth_getBalance, eth_getCode, eth_call, eth_gasPrice, eth_feeHistory, eth_getLogs) without an RPC API key. Input: {method, params?, chain?}. Output: {result, method, chainId, ed25519Attestation}. Latency ~140ms. Cost: $0.001 USDC.`,
              inputSchema: {
                type: "object",
                required: ["method"],
                properties: {
                  method: {
                    type: "string",
                    enum: ["eth_blockNumber", "eth_getBalance", "eth_getCode", "eth_getTransactionCount", "eth_gasPrice", "eth_call", "eth_feeHistory", "eth_getLogs"],
                  },
                  params: { type: "array", description: "JSON-RPC method params" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                },
                examples: [{ method: "eth_blockNumber", params: [] }],
              },
            },
            {
              name: "defi_yield_radar",
              description: `USE WHEN finding safe Base and multi-chain DeFi yields ranked by TVL, organic base APY vs reward emissions, and riskAdjustedYieldScore. Input: {chain?, minTvlUsd?, stablecoinOnly?, limit?}. Output: {count, pools[{protocol, symbol, tvlUsd, apyPct, riskAdjustedYieldScore}], ed25519Attestation}. Latency ~280ms. Cost: $0.004 USDC.`,
              inputSchema: {
                type: "object",
                properties: {
                  chain: { type: "string", default: "Base" },
                  minTvlUsd: { type: "number", default: 100000 },
                  stablecoinOnly: { type: "boolean", default: false },
                  limit: { type: "number", minimum: 1, maximum: 20, default: 10 },
                },
                examples: [{ chain: "Base", minTvlUsd: 100000, stablecoinOnly: true, limit: 10 }],
              },
            },
            {
              name: "arb_simulate",
              description: `USE BEFORE broadcasting any flashloan arb tx to build executeArb calldata for BaseGuardPublicArbExecutor (0x0896...937) and run live Base eth_call simulation for zero-revert execution. Input: {loanToken, midToken, flashLoanAmountWei, router1, router2, calldata1?, calldata2?, minMidOutWei?, minProfitWei?, maxBlock?, recipient?, from?}. Output: {simulation{status, willRevert, safeToBroadcast, estimatedGasLimit}, transaction{to, data}, verifiedSources, ed25519Attestation}. Latency ~220ms. Cost: $0.001 USDC.`,
              inputSchema: {
                type: "object",
                required: ["loanToken", "midToken", "flashLoanAmountWei", "router1", "router2"],
                properties: {
                  loanToken: { type: "string" },
                  midToken: { type: "string" },
                  flashLoanAmountWei: { type: "string" },
                  router1: { type: "string" },
                  calldata1: { type: "string" },
                  router2: { type: "string" },
                  calldata2: { type: "string" },
                  minMidOutWei: { type: "string" },
                  minProfitWei: { type: "string" },
                  maxBlock: { type: "number" },
                  recipient: { type: "string" },
                  from: { type: "string" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS] },
                },
                examples: [
                  {
                    loanToken: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    midToken: "0x4200000000000000000000000000000000000006",
                    flashLoanAmountWei: "1000000000",
                    router1: "0x2626664c2603336E57B271c5C0b26F421741e481",
                    router2: "0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5",
                  },
                ],
              },
            },
            {
              name: "pre_trade_bundle",
              description: `USE BEFORE ANY DEX SWAP OR SNIPE on Base or Solana to run 4 parallel pre-trade checks (Live Price + Token Risk/Honeypot Audit + DEX Slippage + Whale Flow) in one atomic call. Entities: Base 0x ERC-20 contracts, Solana SPL mints. Returns: {verdict, riskScore, priceUsd, liquidityUsd, estimatedSlippageBps, components, ed25519Attestation}. SLA: ~180ms p95, RFC8785 Ed25519 attested. Cost: ${PRE_TRADE_BUNDLE_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                required: ["address"],
                properties: {
                  address: { type: "string", description: "Base 0x ERC-20 token address or Solana SPL mint address" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS, "solana"] },
                  symbol: { type: "string", description: "Optional token ticker symbol" },
                  tradeSizeUsd: { type: "number", minimum: 1, maximum: 10000000, default: 1000 },
                },
                examples: [{ address: config.networkMeta.usdcAddress, chain: config.network, tradeSizeUsd: 1000 }],
              },
            },
            {
              name: "cex_arb_scanner",
              description: `USE WHEN scanning real-time cross-exchange spot arbitrage spreads across OKX, Coinbase, Kraken, Binance, and Bybit. Entities: BTC, ETH, SOL, DOGE, XRP, BNB, SUI, PEPE & major CEX tickers. Returns: {bestBuyVenue, bestSellVenue, spreadBps, estimatedNetBpsAfterFees, actionableArb, venues, ed25519Attestation}. SLA: <120ms SWR cached, 99.9% uptime. Cost: $0.003 USDC.`,
              inputSchema: {
                type: "object",
                properties: {
                  symbol: { type: "string", default: "BTC", description: "Crypto ticker symbol (e.g. BTC, ETH, SOL, DOGE)" },
                },
                examples: [{ symbol: "BTC" }],
              },
            },
            {
              name: "perp_funding_radar",
              description: `USE WHEN hunting delta-neutral perpetual futures funding-rate yields or detecting crowded long/short squeeze risk. Entities: BTC, ETH, SOL, DOGE, XRP, BNB, AVAX, SUI perpetual swaps. Returns: {topOpportunity, rates[{symbol, fundingRatePct, annualizedAprPct, openInterestBase, squeezeRisk, strategy}], ed25519Attestation}. SLA: <120ms SWR cached. Cost: $0.003 USDC.`,
              inputSchema: {
                type: "object",
                properties: {
                  symbols: { type: "array", items: { type: "string" }, description: "Up to 12 perp symbols" },
                },
                examples: [{ symbols: ["BTC", "ETH", "SOL", "DOGE"] }],
              },
            },
            {
              name: "polymarket_arb_detector",
              description: `USE WHEN hunting Polymarket CLOB ask dislocations (executable ask spread, pre-slippage, where YES ask + NO ask < $1.00 after fees), overpriced books (YES+NO > $1.005), or high-volatility spread dislocations. Entities: Polymarket active binary event markets (crypto, macro, politics, sports). Returns: {scannedMarkets, opportunityCount, topOpportunity, opportunities[{question, yesPrice, noPrice, yesAsk, noAsk, executableDepthUsd, arbType, grossEdgePct, netEdgePct, maxSizeHintUsd, liquidityUsd, volume24hUsd, url}], dataAgeMs, ed25519Attestation}. SLA: <140ms SWR cached (30s fresh / 120s stale), Paid-on-Proof 503. Cost: ${POLYMARKET_ARB_DETECTOR_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                properties: {
                  query: { type: "string", description: "Optional topic/keyword filter (e.g. bitcoin, fed, election)" },
                  minLiquidityUsd: { type: "number", default: 5000, description: "Minimum market liquidity in USD" },
                  minEdgePct: { type: "number", default: 0.2, description: "Minimum net edge % after 0.5% fee estimate" },
                  limit: { type: "number", default: 15, minimum: 1, maximum: 40, description: "Max opportunities returned" },
                },
                examples: [{ query: "bitcoin", minLiquidityUsd: 5000, minEdgePct: 0.2, limit: 15 }],
              },
            },
            {
              name: "perp_liquidation_radar",
              description: `USE WHEN detecting imminent perpetual futures liquidation cascades, short-squeeze or long-flush crowding, and estimated liquidation clusters above/below mark. Entities: BTC, ETH, SOL, DOGE, XRP, BNB, AVAX, SUI perpetual swaps. Returns: {count, topShock, signals[{symbol, liquidationRiskScore, squeezeDirection, estimatedLongLiqClusterUsd, estimatedShortLiqClusterUsd, fundingRatePct, annualizedAprPct, openInterestBase, priceUsd, change24hPct, actionableSignal}], ed25519Attestation}. SLA: <150ms SWR cached, Paid-on-Proof 503. Cost: ${PERP_LIQUIDATION_RADAR_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                properties: {
                  symbols: { type: "array", items: { type: "string" }, description: "Up to 12 perp symbols (default BTC,ETH,SOL,DOGE,XRP,BNB,AVAX,SUI)" },
                  minRiskScore: { type: "number", default: 0, minimum: 0, maximum: 100, description: "Minimum liquidationRiskScore (0-100)" },
                },
                examples: [{ symbols: ["BTC", "ETH", "SOL", "DOGE"], minRiskScore: 0 }],
              },
            },
            {
              name: "mev_slippage_simulator",
              description: `USE BEFORE executing medium-to-large DEX swaps on Base or Solana to estimate constant-product AMM price impact, sandwich attack profit exposure, MEV risk level, and order-splitting chunks. Entities: Base 0x ERC-20 token contracts and Solana SPL mints. Returns: {priceImpactBps, estimatedSlippageBps, recommendedMinOutBps, estimatedSandwichProfitUsd, mevRiskLevel, exceedsMaxSlippage, recommendedChunks, executionAdvice, poolLiquidityUsd, poolVolume24hUsd, ed25519Attestation}. SLA: <140ms SWR cached (15s fresh / 90s stale), Paid-on-Proof 503. Cost: ${MEV_SLIPPAGE_SIMULATOR_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                required: ["tokenAddress"],
                properties: {
                  tokenAddress: { type: "string", description: "Base 0x token address or Solana SPL mint" },
                  tradeSizeUsd: { type: "number", default: 1000, minimum: 10, maximum: 10000000 },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS, "solana"], default: "base" },
                  side: { type: "string", enum: ["buy", "sell"], default: "buy" },
                  maxSlippageBps: { type: "number", default: 100, minimum: 1, maximum: 5000 },
                },
                examples: [{ tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 25000, chain: "base", side: "buy", maxSlippageBps: 100 }],
              },
            },
            {
              name: "smart_money_pnl",
              description: `USE WHEN profiling a Base or Solana wallet for copy-trading viability, whale balance maturity, and bot/contract classification. Entities: Base 0x EVM wallets and Solana base58 wallets. Returns: {nativeBalance, txCount, isContract, smartMoneyScore, estimatedWinRatePct, archetype, copyTradeSignal, riskFlags, ed25519Attestation}. SLA: <160ms SWR cached (30s fresh / 120s stale), Paid-on-Proof 503. Cost: ${SMART_MONEY_PNL_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                required: ["wallet"],
                properties: {
                  wallet: { type: "string", description: "Base 0x EVM wallet or Solana base58 wallet address" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS, "solana"], default: "base" },
                },
                examples: [{ wallet: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base" }],
              },
            },
            {
              name: "crypto_catalyst_signal",
              description: `USE WHEN scanning breaking crypto news catalysts for bullish/bearish market bias, regulatory events, exchange listings, exploits, or ETF/macro shocks. Entities: BTC, ETH, SOL, DOGE, XRP, BNB, AVAX, SUI, BASE, USDC news catalysts. Returns: {overallBias, count, catalysts[{title, publishedAt, tickers, direction, impactScore, catalystType, summary}], ed25519Attestation}. SLA: <140ms SWR cached (60s fresh / 300s stale), Paid-on-Proof 503. Cost: ${CRYPTO_CATALYST_SIGNAL_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                properties: {
                  symbol: { type: "string", description: "Optional ticker filter (e.g. BTC, ETH, SOL)" },
                  limit: { type: "number", default: 8, minimum: 1, maximum: 20 },
                },
                examples: [{ symbol: "BTC", limit: 8 }],
              },
            },
            {
              name: "signed_compliance_certificate",
              description: `USE BEFORE institutional treasury transfers or regulated DeFi settlements to obtain a cryptographically signed RFC 8785 JCS + Ed25519 compliance clearance certificate valid for 15 minutes. Entities: Base 0x and Solana base58 wallets plus optional counterparty contracts. Returns: {certificateId, issuedAt, validUntil, wallet, chain, verdict, riskScore, checks, jwksUrl, erc8004AgentId, erc8004RegistryAddress, ed25519Attestation}. SLA: <220ms live screening, pure canonical JSON, Paid-on-Proof 503. Cost: ${SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                required: ["wallet"],
                properties: {
                  wallet: { type: "string", description: "Wallet address to certify (Base 0x or Solana base58)" },
                  counterpartyContract: { type: "string", description: "Optional counterparty contract address" },
                  chain: { type: "string", enum: [...SUPPORTED_EVM_CHAINS, "solana"], default: "base" },
                  purpose: { type: "string", description: "Optional settlement or audit purpose label" },
                },
                examples: [{ wallet: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain: "base", purpose: "TREASURY_SETTLEMENT" }],
              },
            },
            {
              name: "signed_price_attestation",
              description: `USE WHEN autonomous vaults, settlement contracts, or compliance logs require a quorum-verified (>=2 major venues) RFC 8785 JCS + Ed25519 signed median spot price proof valid for 60 seconds. Entities: BTC, ETH, SOL, DOGE, XRP, BNB, AVAX, SUI multi-venue spot markets. Returns: {attestationId, symbol, issuedAt, validUntil, medianPriceUsd, dispersionBps, venueCount, quorumMet, venuePrices, jwksUrl, erc8004AgentId, ed25519Attestation}. SLA: <180ms live quorum, pure canonical JSON, Paid-on-Proof 503. Cost: ${SIGNED_PRICE_ATTESTATION_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                required: ["symbol"],
                properties: {
                  symbol: { type: "string", description: "Crypto ticker (e.g. BTC, ETH, SOL, DOGE, XRP, BNB, AVAX, SUI)" },
                },
                examples: [{ symbol: "BTC" }],
              },
            },
            {
              name: "market_technical_signals",
              description: `USE WHEN sizing crypto entries/exits with deterministic technical indicators on 15m/1H/4H/1D candles. Entities: BTC, ETH, SOL, DOGE, XRP & major CEX pairs. Returns: {signal, score, confidence, indicators{rsi14, ema20, ema50, macd, bollingerPercentB, atrPct}, levels{support20, resistance20}, ed25519Attestation}. SLA: <120ms SWR cached. Cost: $0.003 USDC.`,
              inputSchema: {
                type: "object",
                properties: {
                  symbol: { type: "string", default: "BTC" },
                  timeframe: { type: "string", enum: ["15m", "1H", "4H", "1D"], default: "1H" },
                },
                examples: [{ symbol: "BTC", timeframe: "1H" }],
              },
            },
            {
              name: "crypto_macro_pulse",
              description: `USE WHEN calibrating portfolio risk exposure to live crypto macro regime and Fear & Greed sentiment. Entities: BTC, ETH, SOL, DOGE, XRP majors + Fear & Greed Index. Returns: {regime, suggestedRiskMultiplier, fearGreed{value, classification}, ethBtcRatio, majors, ed25519Attestation}. SLA: <120ms SWR cached. Cost: $0.002 USDC.`,
              inputSchema: {
                type: "object",
                properties: {},
                examples: [{}],
              },
            },
            {
              name: "solana_token_audit",
              description: `USE BEFORE swapping any Solana SPL or Token-2022 token to verify mint/freeze authorities, Token-2022 transfer-hook/permanent-delegate extensions, and top-holder concentration. Entities: Solana SPL mint addresses. Returns: {riskScore, verdict, authorities, topHoldersPct, flags, ed25519Attestation}. SLA: ~320ms p95, Paid-on-Proof 503. Cost: $0.004 USDC.`,
              inputSchema: {
                type: "object",
                required: ["mint"],
                properties: {
                  mint: { type: "string", description: "Base58 Solana SPL token mint address" },
                },
                examples: [{ mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" }],
              },
            },
            {
              name: "solana_newpairs_alpha",
              description: `USE WHEN discovering newly launched high-momentum Solana DEX token pairs filtered by liquidity and buy/sell velocity. Entities: Solana Raydium/Orca/PumpSwap pairs. Returns: {count, pairs[{mint, symbol, priceUsd, liquidityUsd, volume24hUsd, buySellRatio}], ed25519Attestation}. SLA: ~250ms p95. Cost: $0.003 USDC.`,
              inputSchema: {
                type: "object",
                properties: {
                  limit: { type: "number", minimum: 1, maximum: 20, default: 10 },
                  minLiquidityUsd: { type: "number", minimum: 0, default: 10000 },
                },
                examples: [{ limit: 5, minLiquidityUsd: 10000 }],
              },
            },
            {
              name: "agent_web_search",
              description: `USE WHEN an autonomous agent needs live web search results, breaking news catalysts, or documentation lookups without a search API key. Entities: Web queries, crypto news, protocols, docs. Returns: {resultCount, results[{rank, title, url, snippet}], ed25519Attestation}. SLA: ~450ms p95, Paid-on-Proof 503. Cost: $0.003 USDC.`,
              inputSchema: {
                type: "object",
                required: ["query"],
                properties: {
                  query: { type: "string", description: "Search query string" },
                  maxResults: { type: "number", minimum: 1, maximum: 10, default: 5 },
                },
                examples: [{ query: "Base mainnet x402 protocol", maxResults: 5 }],
              },
            },
            {
              name: "pdf_to_markdown",
              description: `USE WHEN reading remote PDF whitepapers, research papers, or invoices as clean LLM-ready Markdown with SSRF protection. Entities: Public https:// PDF URLs. Returns: {estimatedPages, wordCount, markdown, truncated, ed25519Attestation}. SLA: ~600ms p95, Paid-on-Proof 503. Cost: $0.003 USDC.`,
              inputSchema: {
                type: "object",
                required: ["url"],
                properties: {
                  url: { type: "string", description: "Public https:// URL pointing to a PDF file" },
                  maxChars: { type: "number", minimum: 500, maximum: 40000, default: 12000 },
                },
                examples: [{ url: "https://bitcoin.org/bitcoin.pdf", maxChars: 6000 }],
              },
            },
            {
              name: "llm_chat",
              description: `USE WHEN an autonomous agent needs fast LLM chat completions (DeepSeek + free fallback) without an API key or credit card via x402. Entities: Chat messages, prompts, reasoning tasks. Returns: {provider, model, content, usage, ed25519Attestation}. SLA: ~900ms p95, Paid-on-Proof 503 ($0 charged on upstream failure). Cost: ${LLM_CHAT_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                required: ["messages"],
                properties: {
                  model: { type: "string", default: "deepseek-chat" },
                  messages: {
                    type: "array",
                    items: {
                      type: "object",
                      properties: {
                        role: { type: "string", enum: ["system", "user", "assistant"] },
                        content: { type: "string" },
                      },
                    },
                  },
                },
                examples: [{ model: "deepseek-chat", messages: [{ role: "user", content: "Summarize x402 in 1 sentence." }] }],
              },
            },
            {
              name: "mcp_security_eval",
              title: "MCP Server & x402 Security Evaluator",
              description: `USE WHEN auditing any public MCP server or x402 API for TLS/HSTS/CSP headers, RFC 9727 API Catalog, /.well-known/x402.json, MCP tool schema quality & annotations, and HTTP 402 fail-closed posture. Entities: Public https:// MCP & x402 server URLs. Returns: {evalId, targetUrl, overallScore, grade, pillarScores, summary, probes, findings, ed25519Attestation}. SLA: ~1.2s live evaluation, SSRF-hardened, Paid-on-Proof ($0 charged on invalid/private URL). Cost: ${MCP_SECURITY_EVAL_PRICE_USD} USDC.`,
              inputSchema: {
                type: "object",
                required: ["targetUrl"],
                properties: {
                  targetUrl: {
                    type: "string",
                    description: "Public https:// MCP or x402 server URL to evaluate (alias: serverUrl)",
                  },
                  serverUrl: {
                    type: "string",
                    description: "Optional alias for targetUrl",
                  },
                  tier: {
                    type: "string",
                    enum: ["standard", "comprehensive"],
                    default: "standard",
                    description: "Evaluation depth tier",
                  },
                  timeoutMs: {
                    type: "number",
                    minimum: 1000,
                    maximum: 15000,
                    default: 5000,
                    description: "Per-probe HTTP timeout in milliseconds",
                  },
                },
                examples: [{ targetUrl: `${config.publicBaseUrl}/mcp`, tier: "standard" }],
              },
            },
          ];

      const enrichedTools = rawTools.map((tool) => {
        const readOnlyHint = !MUTATING_TOOL_RE.test(tool.name);
        return {
          ...tool,
          title: tool.title ?? deriveToolTitle(tool.name),
          annotations: tool.annotations ?? {
            readOnlyHint,
            destructiveHint: false,
            idempotentHint: readOnlyHint && tool.name !== "llm_chat",
            openWorldHint: tool.name !== "get_oracle_status",
          },
          outputSchema: tool.outputSchema ?? buildToolOutputSchema(tool.name),
        };
      });

      res.json({
        jsonrpc: "2.0",
        id,
        result: {
          tools: enrichedTools,
        },
      });
      return;
    }

    if (rpc?.method === "tools/call") {
      const toolName = rpc.params?.name;
      const args = rpc.params?.arguments ?? {};
      if (toolName === "get_oracle_status") {
        res.json({
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    status: "ok",
                    network: config.network,
                    payTo: config.payTo,
                    pricing: {
                      standard: config.priceUsd,
                      deepHoneypot: config.deepPriceUsd,
                      batch10: config.batchPriceUsd,
                    },
                  },
                  null,
                  2
                ),
              },
            ],
          },
        });
        return;
      }

      if (toolName === "preview_token_audit" && typeof args.address === "string") {
        const parsed = EvmAddressSchema.safeParse(args.address);
        if (!parsed.success) {
          res.json({
            jsonrpc: "2.0",
            id,
            result: { isError: true, content: [{ type: "text", text: "Invalid EVM address" }] },
          });
          return;
        }
        res.json({
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    address: parsed.data,
                    unlockStandardAudit: {
                      method: "POST",
                      url: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`,
                      priceUsd: config.priceUsd,
                    },
                    unlockDeepHoneypot: {
                      method: "POST",
                      url: `${config.publicBaseUrl}${DEEP_ENDPOINT_PATH}`,
                      priceUsd: config.deepPriceUsd,
                    },
                    prepaidCreditsUrl: `${config.publicBaseUrl}/credits`,
                    prepaidStarterHint: `Pass X-BaseGuard-Key: bg_live_... on /mcp (from $1 across ${creditDepositRailCount} deposit rails incl. TRON TRC-20 USDT) to execute paid tools directly inside Claude/Cursor, or pay per call via x402 v2 across 10 chains.`,
                    preSignEnforcerSdk: `${config.publicBaseUrl}/enforcer.mjs`,
                  },
                  null,
                  2
                ),
              },
            ],
          },
        });
        return;
      }

      const paidMcpToolMap: Record<string, { endpoint: string; price: string }> = {
        audit_token_risk: { endpoint: PAID_ENDPOINT_PATH, price: config.priceUsd },
        wallet_compliance_check: { endpoint: COMPLIANCE_ENDPOINT_PATH, price: config.compliancePriceUsd },
        deep_honeypot_audit: { endpoint: DEEP_ENDPOINT_PATH, price: config.deepPriceUsd },
        batch_risk_audit: { endpoint: BATCH_ENDPOINT_PATH, price: config.batchPriceUsd },
        tx_firewall: { endpoint: TX_FIREWALL_PATH, price: config.txFirewallPriceUsd },
        launch_radar: { endpoint: LAUNCH_RADAR_PATH, price: config.launchRadarPriceUsd },
        x402_trust_check: { endpoint: X402_TRUST_PATH, price: "$0.005" },
        clean_extract: { endpoint: CLEAN_EXTRACT_PATH, price: "$0.005" },
        wallet_alpha_profile: { endpoint: WALLET_ALPHA_PATH, price: config.walletAlphaPriceUsd },
        quick_vet: { endpoint: QUICK_VET_PATH, price: "$0.003" },
        base_gas_oracle: { endpoint: BASE_GAS_ORACLE_PATH, price: "$0.002" },
        url_phishing_check: { endpoint: URL_PHISHING_PATH, price: "$0.005" },
        live_token_price: { endpoint: LIVE_TOKEN_PRICE_PATH, price: "$0.002" },
        prediction_market_odds: { endpoint: PREDICTION_ODDS_PATH, price: "$0.003" },
        basename_resolve: { endpoint: BASENAME_RESOLVE_PATH, price: "$0.001" },
        dex_liquidity_quote: { endpoint: DEX_LIQUIDITY_QUOTE_PATH, price: "$0.002" },
        whale_flow_signal: { endpoint: WHALE_FLOW_SIGNAL_PATH, price: "$0.003" },
        arb_spread_scanner: { endpoint: ARB_SPREAD_SCANNER_PATH, price: config.arbSpreadScannerPriceUsd },
        web_extract_md: { endpoint: WEB_EXTRACT_MD_PATH, price: "$0.002" },
        base_rpc_read: { endpoint: BASE_RPC_READ_PATH, price: "$0.001" },
        defi_yield_radar: { endpoint: DEFI_YIELD_RADAR_PATH, price: "$0.004" },
        arb_simulate: { endpoint: ARB_SIMULATE_PATH, price: "$0.001" },
        solana_token_audit: { endpoint: SOLANA_TOKEN_AUDIT_PATH, price: "$0.004" },
        solana_newpairs_alpha: { endpoint: SOLANA_NEWPAIRS_ALPHA_PATH, price: "$0.003" },
        cex_arb_scanner: { endpoint: CEX_ARB_SCANNER_PATH, price: "$0.003" },
        perp_funding_radar: { endpoint: PERP_FUNDING_RADAR_PATH, price: "$0.003" },
        market_technical_signals: { endpoint: MARKET_TECHNICAL_SIGNALS_PATH, price: "$0.003" },
        crypto_macro_pulse: { endpoint: CRYPTO_MACRO_PULSE_PATH, price: "$0.002" },
        agent_web_search: { endpoint: AGENT_WEB_SEARCH_PATH, price: "$0.003" },
        pdf_to_markdown: { endpoint: PDF_TO_MARKDOWN_PATH, price: "$0.003" },
        llm_chat: { endpoint: LLM_CHAT_PATH, price: LLM_CHAT_PRICE_USD },
        pre_trade_bundle: { endpoint: PRE_TRADE_BUNDLE_PATH, price: PRE_TRADE_BUNDLE_PRICE_USD },
        polymarket_arb_detector: { endpoint: POLYMARKET_ARB_DETECTOR_PATH, price: POLYMARKET_ARB_DETECTOR_PRICE_USD },
        perp_liquidation_radar: { endpoint: PERP_LIQUIDATION_RADAR_PATH, price: PERP_LIQUIDATION_RADAR_PRICE_USD },
        mev_slippage_simulator: { endpoint: MEV_SLIPPAGE_SIMULATOR_PATH, price: MEV_SLIPPAGE_SIMULATOR_PRICE_USD },
        smart_money_pnl: { endpoint: SMART_MONEY_PNL_PATH, price: SMART_MONEY_PNL_PRICE_USD },
        crypto_catalyst_signal: { endpoint: CRYPTO_CATALYST_SIGNAL_PATH, price: CRYPTO_CATALYST_SIGNAL_PRICE_USD },
        signed_compliance_certificate: { endpoint: SIGNED_COMPLIANCE_CERTIFICATE_PATH, price: SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD },
        signed_price_attestation: { endpoint: SIGNED_PRICE_ATTESTATION_PATH, price: SIGNED_PRICE_ATTESTATION_PRICE_USD },
        mcp_security_eval: { endpoint: MCP_SECURITY_EVAL_PATH, price: MCP_SECURITY_EVAL_PRICE_USD },
      };
      if (toolName && toolName in paidMcpToolMap) {
        const { endpoint, price } = paidMcpToolMap[toolName];
        const hdr = (name: string): string => {
          const val = req.headers?.[name.toLowerCase()];
          return Array.isArray(val) ? String(val[0] || "") : String(val || "");
        };
        const rawBearer = hdr("authorization").replace(/^Bearer\s+/i, "").trim();
        const prepaidKey = hdr("x-baseguard-key").trim() || (rawBearer.startsWith("bg_") ? rawBearer : "");
        const targetPort = req.localPort || config.port;
        if (prepaidKey) {
          try {
            const internalUrl = `http://127.0.0.1:${targetPort}${endpoint}`;
            const upstream = await fetch(internalUrl, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Accept: "application/json",
                "X-BaseGuard-Key": prepaidKey,
              },
              body: JSON.stringify(args ?? {}),
              signal: AbortSignal.timeout(25_000),
            });
            const bodyText = await upstream.text();
            if (upstream.ok) {
              res.json({
                jsonrpc: "2.0",
                id,
                result: {
                  content: [{ type: "text", text: bodyText }],
                },
              });
              return;
            }
            res.json({
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [
                  {
                    type: "text",
                    text: JSON.stringify(
                      {
                        status: upstream.status,
                        endpoint: `${config.publicBaseUrl}${endpoint}`,
                        error: bodyText.slice(0, 500),
                        topupUrl: `${config.publicBaseUrl}/credits`,
                      },
                      null,
                      2
                    ),
                  },
                ],
              },
            });
            return;
          } catch (err) {
            res.json({
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [
                  {
                    type: "text",
                    text: JSON.stringify(
                      {
                        status: 502,
                        error: err instanceof Error ? err.message : "MCP paid tool dispatch failed",
                        chargeOnError: false,
                      },
                      null,
                      2
                    ),
                  },
                ],
              },
            });
            return;
          }
        }

        const supportedNetworks =
          config.network === "base" && process.env.PAYAI_ENABLED !== "false"
            ? [config.networkMeta.caip2, ...PAYAI_SECONDARY_CAIP2_LIST]
            : [config.networkMeta.caip2];

        // Keyless Free Tier on Remote MCP: allowlisted 5 core starter tools share the same per-IP quota
        if (keylessStore.config.enabled && isKeylessAllowlisted(endpoint)) {
          const mcpClientIp = req.clientIp || resolveTrustedClientIp(req);
          try {
            const internalUrl = `http://127.0.0.1:${targetPort}${endpoint}`;
            const keylessRes = await fetch(internalUrl, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Accept: "application/json",
                "X-BaseGuard-Internal-Keyless-Token": internalKeylessToken,
                "X-BaseGuard-Internal-Keyless-Ip": mcpClientIp,
              },
              body: JSON.stringify(args ?? {}),
              signal: AbortSignal.timeout(20_000),
            });
            const rawText = await keylessRes.text();
            if (keylessRes.ok || keylessRes.status === 429 || keylessRes.status === 402) {
              res.json({
                jsonrpc: "2.0",
                id,
                result: {
                  content: [{ type: "text", text: rawText }],
                },
              });
              return;
            }
            if (keylessRes.status >= 400 && keylessRes.status < 500) {
              res.json({
                jsonrpc: "2.0",
                id,
                result: {
                  isError: true,
                  content: [{ type: "text", text: rawText.slice(0, 800) }],
                },
              });
              return;
            }
          } catch {
            // Fall through to standard 402 challenge on transient internal error
          }
        }

        res.json({
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    status: 402,
                    protocol: "x402-v2",
                    chargeOnError: false,
                    message: `Paid tool (${price}, Paid-on-Proof: $0 charged on error). Unlock instantly either via (1) x402 v2 USDC on any of ${supportedNetworks.length} chains with PAYMENT-SIGNATURE header at POST ${config.publicBaseUrl}${endpoint}, OR (2) for Claude Desktop / Cursor / non-wallet MCP clients, get a $1 starter prepaid API key at ${config.publicBaseUrl}/credits and pass header X-BaseGuard-Key: bg_live_... on this same /mcp endpoint.`,
                    paymentUrl: `${config.publicBaseUrl}${endpoint}`,
                    priceUsd: price,
                    supportedNetworks,
                    payTo: config.payTo,
                    asset: config.networkMeta.usdcAddress,
                    prepaidCreditsUrl: `${config.publicBaseUrl}/credits`,
                    prepaidHeader: "X-BaseGuard-Key",
                    preSignEnforcerSdk: `${config.publicBaseUrl}/enforcer.mjs`,
                    actionGateEndpoint: `${config.publicBaseUrl}/api/v1/action-gate`,
                    ...(keylessStore.config.enabled
                      ? { keylessStarterTier: buildPaidOnlyKeylessHint(config.publicBaseUrl) }
                      : {}),
                  },
                  null,
                  2
                ),
              },
            ],
          },
        });
        return;
      }
    }

    res.status(400).json({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: "Unsupported MCP method or tool" },
    });
  };

  // Spec-compliant MCP Streamable HTTP front: ping, notifications (202), resources/prompts lists,
  // protocol version negotiation and JSON-RPC batches. Directory liveness bots (mcpbeat, Glama,
  // SentinelOracle, histor...) call these; returning 400 marked the server as unhealthy.
  const mcpDispatch = async (
    body: unknown,
    headers?: Record<string, string | string[] | undefined>,
    clientIp?: string,
    localPort?: number
  ): Promise<{ status: number; body: unknown } | null> => {
    const rpc = (body ?? {}) as { id?: string | number | null; method?: string; params?: { protocolVersion?: string } };
    const id = rpc.id ?? null;
    const method = typeof rpc.method === "string" ? rpc.method : "";
    if (method.startsWith("notifications/") || (rpc.id === undefined && method && method !== "initialize")) {
      return null; // notification: no response body
    }
    if (method === "ping") return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };
    if (method === "resources/list") return { status: 200, body: { jsonrpc: "2.0", id, result: { resources: [] } } };
    if (method === "resources/templates/list") return { status: 200, body: { jsonrpc: "2.0", id, result: { resourceTemplates: [] } } };
    if (method === "prompts/list") return { status: 200, body: { jsonrpc: "2.0", id, result: { prompts: [] } } };
    if (method === "logging/setLevel") return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };
    if (method === "initialize") {
      const requested = rpc.params?.protocolVersion;
      const protocolVersion = requested && MCP_PROTOCOL_VERSIONS.includes(requested) ? requested : "2025-06-18";
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion,
            capabilities: { tools: { listChanged: false }, resources: {}, prompts: {}, logging: {} },
            serverInfo: { name: "baseguard-x402-oracle", title: "BaseGuard x402 Oracle", version: CATALOG_VERSION },
            instructions: `Free keyless starter tier: ${keylessStore.config.dailyLimit} requests/day (${keylessStore.config.burstPerMin}/min burst) on 5 core risk/price tools (live_token_price, audit_token_risk, solana_token_audit, url_phishing_check, quick_vet) — no API key or wallet needed to evaluate. For all 68 endpoints & Ed25519 signed receipts, pass X-BaseGuard-Key (from $1 at ${config.publicBaseUrl}/credits) or settle via ${CATALOG_PROTOCOL} USDC across 10 chains.`,
          },
        },
      };
    }
    if (!method) {
      return { status: 200, body: { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid Request: missing method" } } };
    }
    let status = 200;
    let out: unknown = null;
    const capture: McpRes = {
      status(code: number) { status = code; return capture; },
      json(b: unknown) { out = b; return capture; },
    };
    await handleMcpSingle({ body, headers, clientIp, localPort }, capture);
    // JSON-RPC errors are transported with HTTP 200 per MCP Streamable HTTP.
    return { status: status >= 500 ? status : 200, body: out };
  };

  const extractMcpClientIp = (req: Request): string => {
    const cfIp = req.header("cf-ray") ? req.header("cf-connecting-ip")?.trim() : undefined;
    return cfIp || req.ip || req.socket.remoteAddress || "unknown";
  };

  app.post("/mcp", async (req: Request, res: Response) => {
    res.setHeader("MCP-Protocol-Version", String(req.header("mcp-protocol-version") || "2025-06-18"));
    const mcpIp = extractMcpClientIp(req);
    const localPort = req.socket?.localPort || config.port;
    if (Array.isArray(req.body)) {
      if (req.body.length === 0) {
        res.status(200).json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: empty batch" } });
        return;
      }
      const results = (await Promise.all(req.body.slice(0, 20).map((m: unknown) => mcpDispatch(m, req.headers, mcpIp, localPort))))
        .filter((r): r is { status: number; body: unknown } => r !== null)
        .map((r) => r.body);
      if (results.length === 0) { res.status(202).end(); return; }
      res.status(200).json(results);
      return;
    }
    const r = await mcpDispatch(req.body, req.headers, mcpIp, localPort);
    if (!r) { res.status(202).end(); return; }
    res.status(r.status).json(r.body);
  });
  // Some agent clients POST JSON-RPC to the site root instead of /mcp.
  app.post("/", async (req: Request, res: Response, next) => {
    const b = req.body as { jsonrpc?: string } | unknown[] | undefined;
    const isRpc = Array.isArray(b) || (b && typeof b === "object" && (b as { jsonrpc?: string }).jsonrpc === "2.0");
    if (!isRpc) { next(); return; }
    const mcpIp = extractMcpClientIp(req);
    const localPort = req.socket?.localPort || config.port;
    const r = Array.isArray(b) ? null : await mcpDispatch(b, req.headers, mcpIp, localPort);
    if (Array.isArray(b)) {
      const results = (await Promise.all(b.slice(0, 20).map((m) => mcpDispatch(m, req.headers, mcpIp, localPort)))).filter((x) => x !== null).map((x) => x!.body);
      if (results.length === 0) { res.status(202).end(); return; }
      res.json(results);
      return;
    }
    if (!r) { res.status(202).end(); return; }
    res.status(r.status).json(r.body);
  });

  app.get("/api/v1/bazaar.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildBazaarManifest(config));
  });

  // ---------------------------------------------------------------------------
  // Free Endpoints: SSR Web UI (AIO/GEO/SEO), Directory, Docs, Programmatic Token Pages
  // ---------------------------------------------------------------------------
  app.get(["/", "/index.md", "/.md"], (req: Request, res: Response) => {
    if (req.path === "/") {
      funnelTracker.track("page_view", extractAttributionSource(req), "/");
    }
    if (wantsMarkdown(req)) {
      sendMarkdown(
        res,
        renderLandingMarkdown(config, metrics.getSummary(), recentFeed.list(10)),
        "public, max-age=60"
      );
      return;
    }
    const accept = req.header("Accept") || "";
    if (accept.includes("text/html")) {
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Vary", "Accept");
      res.setHeader("Cache-Control", "public, max-age=60");
      res.send(renderLandingHtml(config, metrics.getSummary(), recentFeed.list(10)));
      return;
    }
    res.setHeader("Vary", "Accept");
    res.json({
      service: config.agentName,
      version: CATALOG_VERSION,
      protocol: CATALOG_PROTOCOL,
      network: config.network,
      paidEndpointCount: CATALOG_PAID_ENDPOINT_COUNT,
      mcpToolCount: CATALOG_REMOTE_MCP_TOOL_COUNT,
      priceRange: CATALOG_PRICE_RANGE,
      description:
        "Pay-per-call agent services across 10 networks, no API key: LLM chat, deep research with citations, live web search, structured scraping and market data, plus token risk and honeypot checks with signed evidence.",
      featuredPaidServices: [
        { method: "POST", path: DEEP_RESEARCH_PATH, priceUsd: DEEP_RESEARCH_PRICE_USD, asset: "USDC" },
        { method: "POST", path: CHAT_COMPLETIONS_PATH, priceUsd: CHAT_COMPLETIONS_PRICE_USD, asset: "USDC" },
        { method: "POST", path: AGENT_WEB_SEARCH_PATH, priceUsd: "$0.003", asset: "USDC" },
        { method: "POST", path: SCRAPE_STRUCTURED_PATH, priceUsd: SCRAPE_STRUCTURED_PRICE_USD, asset: "USDC" },
        { method: "POST", path: LIVE_TOKEN_PRICE_PATH, priceUsd: "$0.002", asset: "USDC" },
      ],
      paidEndpoint: {
        method: "POST",
        path: PAID_ENDPOINT_PATH,
        priceUsd: config.priceUsd,
        asset: "USDC",
      },
      walletComplianceEndpoint: {
        method: "POST",
        path: COMPLIANCE_ENDPOINT_PATH,
        priceUsd: config.compliancePriceUsd,
        asset: "USDC",
      },
      deepPaidEndpoint: {
        method: "POST",
        path: DEEP_ENDPOINT_PATH,
        priceUsd: config.deepPriceUsd,
        asset: "USDC",
      },
      batchPaidEndpoint: {
        method: "POST",
        path: BATCH_ENDPOINT_PATH,
        priceUsd: config.batchPriceUsd,
        maxAddresses: 10,
        asset: "USDC",
      },
      secondaryPaymentRail: {
        header: "X-PAYMENT-ETH-TX",
        assets: ["ETH", "WETH"],
        wethAddress: BASE_WETH_ADDRESS,
        payTo: config.payTo,
        network: config.network,
        replayProtected: true,
      },
      agentWall: {
        page: "/wall",
        json: "/api/v1/wall.json",
        totalTiles: 100000,
        soldTiles: agentWallStore.soldCount,
        goalUsd: 1000000,
        sponsored: true,
        claim: "POST /api/v1/wall/precheck reserves a tile for 60 minutes with a unique exact USDC amount; pay it on Base from any wallet/exchange (no wallet connect, no signature), then POST /api/v1/wall/claim {reservationId, txHash}.",
        note: "Advertising tiles only; zero effect on risk scores, rankings or verification. Not counted in the 68 pay-per-call x402 APIs.",
      },
      spotlight: {
        page: "/spotlight",
        json: "/api/v1/spotlight.json",
        slotCount: 5,
        freeSlots: spotlightStore.freeSlotCount(),
        durationDays: 7,
        nextPriceUsd: spotlightStore.nextPriceMicroUsd / 1_000_000,
        sponsored: true,
        claim: "POST /api/v1/spotlight/precheck reserves a slot for 60 minutes with a unique exact USDC amount; pay it on Base from any wallet/exchange (no wallet connect, no signature), then POST /api/v1/spotlight/claim {reservationId, txHash}.",
        note: "Sponsored placement in llms.txt only; zero effect on risk scores, rankings or verification. Not counted in the 68 pay-per-call x402 APIs.",
      },
      discovery: {
        agentCard: "/.well-known/agent-card.json",
        x402Manifest: "/.well-known/x402.json",
        aiPlugin: "/.well-known/ai-plugin.json",
        openapi: "/openapi.json",
        llmsTxt: "/llms.txt",
        llmsFullTxt: "/llms-full.txt",
        bazaarManifest: "/api/v1/bazaar.json",
        recentFeed: "/feed/recent",
        robotsTxt: "/robots.txt",
        sitemapXml: "/sitemap.xml",
        health: "/api/v1/health",
        preview: `/api/v1/preview?address=${config.networkMeta.usdcAddress}`,
      },
    });
  });

  app.get("/directory", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=60");
    res.send(renderDirectoryHtml(config, recentFeed.list(50)));
  });

  app.get("/logo.png", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "image/png");
    res.setHeader("Cache-Control", "public, max-age=86400");
    res.send(RAVEN_LOGO_PNG);
  });

  app.get("/api/v1/grok-tools.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json({
      schemaVersion: "1.0.0",
      provider: "BaseGuard",
      baseUrl: config.publicBaseUrl,
      authHeaders: {
        prepaidApiKey: "X-API-Key: bg_live_...",
        x402v2: "PAYMENT-SIGNATURE: <base64 Base Mainnet USDC EIP-3009 signature>",
      },
      creditPlansUrl: `${config.publicBaseUrl}/api/v1/credits/plans`,
      tools: [
        {
          type: "function",
          function: {
            name: "baseguard_quick_vet",
            description: "Fast $0.003 pre-trade safety gate for any Base ERC-20 token before swapping.",
            parameters: {
              type: "object",
              required: ["address"],
              properties: {
                address: { type: "string", description: "0x Base token contract address" },
                chain: { type: "string", default: "base" },
              },
            },
          },
          endpoint: `${config.publicBaseUrl}/api/v1/quick-vet`,
          priceUsd: "$0.003",
        },
        {
          type: "function",
          function: {
            name: "baseguard_solana_token_audit",
            description: "Live $0.004 Solana SPL / Token-2022 rug-check (mint/freeze authority & top-10 holder %).",
            parameters: {
              type: "object",
              required: ["mint"],
              properties: {
                mint: { type: "string", description: "Base58 Solana SPL mint address" },
              },
            },
          },
          endpoint: `${config.publicBaseUrl}/api/v1/solana-token-audit`,
          priceUsd: "$0.004",
        },
        {
          type: "function",
          function: {
            name: "baseguard_tx_firewall",
            description: "Pre-sign drainer & malicious approval firewall ($0.020) before signing any EVM transaction.",
            parameters: {
              type: "object",
              required: ["to"],
              properties: {
                to: { type: "string" },
                data: { type: "string" },
                from: { type: "string" },
              },
            },
          },
          endpoint: `${config.publicBaseUrl}/api/v1/tx-firewall`,
          priceUsd: "$0.020",
        },
        {
          type: "function",
          function: {
            name: "baseguard_dex_liquidity_quote",
            description: "Live DEX pool liquidity depth & swap quote on Base ($0.002).",
            parameters: {
              type: "object",
              required: ["tokenAddress"],
              properties: {
                tokenAddress: { type: "string" },
              },
            },
          },
          endpoint: `${config.publicBaseUrl}/api/v1/dex-liquidity-quote`,
          priceUsd: "$0.002",
        },
        {
          type: "function",
          function: {
            name: "baseguard_arb_simulate",
            description: "Zero-revert eth_call simulation & calldata builder for Base 0%-fee Morpho flashloan arbs ($0.001).",
            parameters: {
              type: "object",
              required: ["loanToken", "midToken", "flashLoanAmountWei", "router1", "router2"],
              properties: {
                loanToken: { type: "string" },
                midToken: { type: "string" },
                flashLoanAmountWei: { type: "string" },
                router1: { type: "string" },
                router2: { type: "string" },
              },
            },
          },
          endpoint: `${config.publicBaseUrl}/api/v1/arb-simulate`,
          priceUsd: "$0.001",
        },
      ],
    });
  });

  app.get("/radar", (req: Request, res: Response) => {
    funnelTracker.track("page_view", extractAttributionSource(req), "/radar");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=60");
    res.send(renderLiveRadarHtml(config));
  });

  app.get("/credits", (req: Request, res: Response) => {
    funnelTracker.track("page_view", extractAttributionSource(req), "/credits");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=60");
    const baseHtml = renderCreditsCheckoutHtml(config);
    const safety = DEFAULT_SPEND_SAFETY_METADATA;
    const extraSection = [
      `<section class="card" id="spend-safety-policy" style="margin-top:22px;">`,
      `  <div class="step-label">Spend-Safety Defaults · x402 $1 Cap Friendly</div>`,
      `  <h2 style="margin:6px 0 8px;font-size:1.08rem;">Zero Auto-Recharge &amp; Predictable Agent Guardrails</h2>`,
      `  <p style="margin:0;font-size:0.86rem;color:var(--mint-cream);">`,
      `    <code>autoRecharge: ${String(safety.autoRecharge)}</code> &middot; Alert thresholds: <code>${safety.alertThresholds.join("%, ")}%</code> used &middot; ${safety.unusedCreditPolicy}`,
      `  </p>`,
      `</section>`,
      `<section class="card" id="alert-tiers" style="margin-top:22px;">`,
      `  <div class="step-label">Risk Alert Subscriptions</div>`,
      `  <h2 style="margin:6px 0 8px;font-size:1.08rem;">Alerts Starter $19/mo · Alerts Pro $29/mo</h2>`,
      `  <p style="margin:0;font-size:0.86rem;">Informational risk alerts only: liquidation clusters, funding extremes, catalyst events and token-risk warnings. BaseGuard is security and market-data software with prepaid internal credits — no custody, no order routing, no trading bot, no profit guarantee and no personalized investment advice. ${isCreemCheckoutEnabled() ? "Pay by card below, or use Telegram Stars and USDC prepaid credits." : "Card checkout is not open yet; current channels are Telegram Stars and USDC prepaid credits."} Support: <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a></p>`,
      renderCreemCheckoutButtonsHtml(["alerts_19", "alerts_29", "signed_report_79", "api_credits_20"]),
      `</section>`,
      renderAgentAllowlistSnippetsHtml(config.publicBaseUrl, config.payTo),
    ].join("\n");
    const injectedHtml = baseHtml.includes("</main>")
      ? baseHtml.replace("</main>", `${extraSection}\n</main>`)
      : `${baseHtml}\n${extraSection}`;
    res.send(injectedHtml);
  });

  app.get("/report", (req: Request, res: Response) => {
    funnelTracker.track("page_view", extractAttributionSource(req), "/report");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=60");
    res.send(
      renderReportHtml({
        ...config,
        address: typeof req.query.address === "string" ? req.query.address : undefined,
        ref: typeof req.query.ref === "string" ? req.query.ref : typeof req.query.src === "string" ? req.query.src : undefined,
      })
    );
  });

  app.get("/partners", (req: Request, res: Response) => {
    funnelTracker.track("page_view", extractAttributionSource(req), "/partners");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderPartnersHtml(config));
  });

  app.get("/audit-mcp", (req: Request, res: Response) => {
    funnelTracker.track("audit_mcp_view", extractAttributionSource(req), "/audit-mcp");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderAuditMcpHtml(config.publicBaseUrl));
  });

  app.get("/brand-watch", (req: Request, res: Response) => {
    funnelTracker.track("brand_watch_view", extractAttributionSource(req), "/brand-watch");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderBrandWatchHtml(config.publicBaseUrl));
  });


  // ---- Agent Wall: 100,000 sponsored tiles, tiers sum to exactly $1,000,000.
  // Advertising only; zero effect on scores/rankings. Hash-only checkout:
  // precheck reserves the tile with a unique exact amount, claim verifies
  // that exact payment inside the reservation window. No wallet connect,
  // no signature. Not an x402 paid API, so the 66 count is unchanged.
  const wallScreenUrl = async (url: string) => {
    try {
      const check = await runUrlPhishingCheck({
        url,
        paymentNetwork: config.network,
        priceUsd: "$0",
        payer: null,
        paymentRail: "x402-usdc",
        dnsLookup: options.dnsLookup,
        fetchImpl: options.wallScreenFetch,
      });
      const hardFindings = check.findings.filter((f) =>
        /DRAINER|SEED_PHRASE|LOOKALIKE|PUNYCODE/.test(f)
      );
      // Do not penalize legitimate startup sites purely because they timed out,
      // returned 403 to bots, or lacked an HSTS header while unreachable.
      const isOnlyUnreachable =
        !check.reachable &&
        hardFindings.length === 0 &&
        check.findings.every((f) =>
          f === "UNREACHABLE_OR_TIMEOUT" || f === "MISSING_HSTS_HEADER"
        );
      return {
        ok: isOnlyUnreachable || (check.risk.score < 50 && hardFindings.length === 0),
        score: check.risk.score,
        verdict: check.risk.verdict,
        findings: check.findings,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      // Keep strict SSRF rejection for private/loopback/metadata/rebinding/non-http(s),
      // while allowing transient DNS lookup failures with a warning flag.
      const isTransientDns =
        /^DNS resolution (failed|returned no addresses) for host /i.test(msg);
      if (isTransientDns) {
        return {
          ok: true,
          score: 15,
          verdict: "LOW",
          findings: ["UNREACHABLE_OR_TIMEOUT"],
        };
      }
      return { ok: false, score: 100, verdict: "CRITICAL", findings: ["UNSAFE_URL"] };
    }
  };

  const tronPayTo = resolveTronPayTo(config.tronPayTo);

  app.get("/wall", (req: Request, res: Response) => {
    funnelTracker.track("agent_wall_view", extractAttributionSource(req), "/wall");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=60");
    res.send(
      renderWallHtml({
        baseUrl: config.publicBaseUrl,
        network: config.network,
        payTo: config.payTo,
        usdcAddress: config.networkMeta.usdcAddress,
        store: agentWallStore,
        tronPayTo,
        traffic: analyticsStore.publicWallReach(7),
      })
    );
  });

  // Sipiteno barter logo (embedded; the block itself expires 2027-01-06).
  app.get("/wall-logos/sipiteno.png", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "image/png");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
    res.setHeader("Cache-Control", "public, max-age=86400");
    res.send(SIPITENO_LOGO_PNG);
  });

  app.get("/wall-logos/:file", (req: Request, res: Response) => {
    const logo = wallLogoStore.read(typeof req.params.file === "string" ? req.params.file : "");
    if (!logo) {
      res.status(404).json({ error: "LOGO_NOT_FOUND" });
      return;
    }
    res.setHeader("Content-Type", logo.contentType);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
    res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
    res.send(logo.buffer);
  });

  app.get("/api/v1/wall.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=60");
    res.json({
      ...buildWallJson(config.publicBaseUrl, agentWallStore, analyticsStore.publicWallReach(7)),
      paymentRails: buildWallPaymentRails(config.payTo, tronPayTo),
    });
  });

  app.get("/api/v1/wall/click/:tileIndex", (req: Request, res: Response) => {
    const raw = String(req.params.tileIndex ?? "");
    const idx = Number(raw);
    if (!/^\d+$/.test(raw) || !Number.isInteger(idx) || idx < 0 || idx >= WALL_TOTAL_TILES) {
      res.status(400).json({ error: "INVALID_TILE", message: `tileIndex must be 0-${WALL_TOTAL_TILES - 1}.` });
      return;
    }
    const tile = agentWallStore.getTile(idx);
    if (!tile) { res.status(404).json({ error: "TILE_NOT_SOLD" }); return; }
    let dest: URL;
    try { dest = new URL(tile.url); } catch { res.status(502).json({ error: "INVALID_TILE_URL" }); return; }
    if (dest.protocol !== "https:" && dest.protocol !== "http:") { res.status(502).json({ error: "INVALID_TILE_URL" }); return; }
    const cls = classifyVisitor(req.headers["user-agent"], req.path, { accept: req.headers.accept, acceptLanguage: req.headers["accept-language"] });
    const kind = cls === "human_candidate" ? "human" : (cls === "agent_api" || cls === "script") ? "agent" : null;
    if (kind) {
      const ip = String(req.headers["x-forwarded-for"] ?? req.socket.remoteAddress ?? "").split(",")[0].trim();
      agentWallStore.recordClick(idx, kind, ip ? hashWithSalt(ip, "wall-click") : undefined);
    }
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.redirect(302, dest.toString());
  });

  app.get("/api/v1/wall/badge/:tileIndex", (req: Request, res: Response) => {
    const raw = String(req.params.tileIndex ?? "").replace(/\.svg$/i, "");
    const idx = Number(raw);
    if (!/^\d+$/.test(raw) || !Number.isInteger(idx) || idx < 0 || idx >= WALL_TOTAL_TILES) {
      res.status(400).json({ error: "INVALID_TILE", message: `tileIndex must be 0-${WALL_TOTAL_TILES - 1}.` });
      return;
    }
    const tile = agentWallStore.getTile(idx);
    res.setHeader("Content-Type", "image/svg+xml; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.send(renderWallBadgeSvg(tile, idx));
  });

  app.post("/api/v1/wall/precheck", async (req: Request, res: Response) => {
    const validation = validateWallClaimInput((req.body ?? {}) as Record<string, unknown>);
    if (!validation.ok) {
      res.status(400).json({ error: validation.code, message: validation.message });
      return;
    }
    const { input } = validation;
    const tip = parseTipMicroUsd((req.body ?? {}).tipUsd, { required: false });
    if (!tip.ok) {
      res.status(400).json({ error: tip.code, message: tip.message });
      return;
    }
    const screen = await wallScreenUrl(input.url);
    if (!screen.ok) {
      res.status(422).json({
        error: "URL_REJECTED",
        message: "This URL failed the phishing/drainer screen and cannot be published on the wall. Do not pay for this tile.",
        screen,
      });
      return;
    }
    // Optional logo: uploaded file (base64 png/jpg/webp, max 512KB) wins
    // over logoUrl. Stored under /data with a random name; SVG rejected.
    let logoUrl = input.logoUrl;
    const logoUpload = (req.body ?? {}).logoUpload;
    if (logoUpload !== undefined && logoUpload !== null && logoUpload !== "") {
      const parsed = parseWallLogoUpload(logoUpload);
      if (!parsed.ok) {
        res.status(400).json({ error: parsed.code, message: parsed.message });
        return;
      }
      logoUrl = wallLogoStore.save(parsed.upload);
      if (!logoUrl) {
        res.status(502).json({ error: "LOGO_STORE_FAILED", message: "Logo could not be stored. Try a logoUrl instead." });
        return;
      }
    }
    // Hash-only flow: reserve tile/block + tier price for 60 minutes with
    // a unique exact payment amount. No wallet connect, no signature.
    const created = await withWallClaimLock(async () =>
      agentWallStore.createReservation({ ...input, logoUrl, tipMicroUsd: tip.tipMicroUsd })
    );
    if (!created.ok) {
      if (logoUrl && logoUrl.startsWith("/wall-logos/")) wallLogoStore.delete(logoUrl);
      const taken = created.takenIndexes ?? [];
      const reserved = created.reservedIndexes ?? [];
      const message =
        created.reason === "WALL_SOLD_OUT"
          ? "All 100,000 Agent Wall tiles are sold or reserved."
          : created.reason === "BLOCK_TOO_LARGE"
            ? "A block can contain at most 10,000 tiles per reservation. Split it into smaller blocks."
            : created.reason === "TILE_TAKEN"
              ? taken.length > 1
                ? `Block rejected: ${taken.length} tile(s) in it are already sold (${taken.slice(0, 10).map((i) => "#" + i).join(", ")}${taken.length > 10 ? ", …" : ""}). Nothing was reserved; pick a fully empty block.`
                : `Tile #${taken[0] ?? input.tileIndex} is already sold. Pick another or omit tileIndex for auto-assign.`
              : reserved.length > 1
                ? `Block rejected: ${reserved.length} tile(s) in it are reserved by another buyer for up to 60 minutes. Nothing was reserved; pick a fully empty block.`
                : `Tile #${reserved[0] ?? input.tileIndex} is reserved by another buyer for up to 60 minutes. Pick another or omit tileIndex for auto-assign.`;
      res.status(409).json({
        error: created.reason,
        message,
        ...(taken.length ? { takenIndexes: taken } : {}),
        ...(reserved.length ? { reservedIndexes: reserved } : {}),
      });
      return;
    }
    const r = created.reservation;
    res.json({
      ok: true,
      sponsored: true,
      reservationId: r.id,
      tileIndex: r.tileIndex,
      tileIndexes: r.tileIndexes ?? [r.tileIndex],
      tileCount: r.tileIndexes?.length ?? 1,
      founding: r.tileIndex !== null ? isFoundingTileIndex(r.tileIndex) : false,
      badgeUrl: r.tileIndex !== null ? `${config.publicBaseUrl}/api/v1/wall/badge/${r.tileIndex}.svg` : null,
      ...(r.mcpUrl ? { mcpUrl: r.mcpUrl } : {}),
      ...(r.x402Url ? { x402Url: r.x402Url } : {}),
      ...(r.skillUrl ? { skillUrl: r.skillUrl } : {}),
      ...(r.referrerWallet ? { referrerWallet: r.referrerWallet } : {}),
      block: r.tileIndexes && r.tileIndexes.length > 1 ? wallRectForIndexes(r.tileIndexes) : null,
      logoUrl: r.logoUrl
        ? r.logoUrl.startsWith("/")
          ? `${config.publicBaseUrl}${r.logoUrl}`
          : r.logoUrl
        : null,
      soldTiles: agentWallStore.soldCount,
      priceMicroUsd: r.priceMicroUsd,
      priceUsd: r.priceMicroUsd / 1_000_000,
      tipMicroUsd: r.tipMicroUsd,
      tipUsd: r.tipMicroUsd / 1_000_000,
      amountMicroUsd: r.amountMicroUsd,
      amountUsdExact: formatExactUsd(r.amountMicroUsd),
      tailMicroUsd: r.amountMicroUsd - r.priceMicroUsd - r.tipMicroUsd,
      payTo: config.payTo,
      usdcAddress: config.networkMeta.usdcAddress,
      network: "base",
      chainId: 8453,
      eip681: `ethereum:${config.networkMeta.usdcAddress}@8453/transfer?address=${config.payTo}&uint256=${r.amountMicroUsd}`,
      expiresAt: r.expiresAt,
      screen,
      paymentRails: buildWallPaymentRails(config.payTo, tronPayTo),
      note: "No wallet connect, no signature. Send the EXACT amountUsdExact USDC on Base from any wallet or exchange within 60 minutes — the unique tail binds the payment to your reservation. Then POST /api/v1/wall/claim with {reservationId, txHash}.",
    });
  });

  app.post("/api/v1/wall/tip/precheck", async (req: Request, res: Response) => {
    const validation = validateWallTipInput((req.body ?? {}) as Record<string, unknown>);
    if (!validation.ok) {
      res.status(400).json({ error: validation.code, message: validation.message });
      return;
    }
    const { input } = validation;
    if (input.url) {
      const screen = await wallScreenUrl(input.url);
      if (!screen.ok) {
        res.status(422).json({
          error: "URL_REJECTED",
          message: "This URL failed the phishing/drainer screen and cannot be shown with a tip. Do not pay.",
          screen,
        });
        return;
      }
    }
    const created = await withWallClaimLock(async () => agentWallStore.createTipReservation(input));
    const r = created.reservation;
    res.json({
      ok: true,
      sponsored: true,
      kind: "tip",
      reservationId: r.id,
      tipMicroUsd: r.tipMicroUsd,
      tipUsd: r.tipMicroUsd / 1_000_000,
      amountMicroUsd: r.amountMicroUsd,
      amountUsdExact: formatExactUsd(r.amountMicroUsd),
      tailMicroUsd: r.amountMicroUsd - r.tipMicroUsd,
      payTo: config.payTo,
      usdcAddress: config.networkMeta.usdcAddress,
      network: "base",
      chainId: 8453,
      eip681: `ethereum:${config.networkMeta.usdcAddress}@8453/transfer?address=${config.payTo}&uint256=${r.amountMicroUsd}`,
      expiresAt: r.expiresAt,
      paymentRails: buildWallPaymentRails(config.payTo, tronPayTo),
      note: "No wallet connect, no signature. Send the EXACT amountUsdExact USDC on Base within 60 minutes, then POST /api/v1/wall/claim with {reservationId, txHash}. Tips are separate from the $1,000,000 tile math and have zero effect on scores or rankings.",
    });
  });

  app.post("/api/v1/wall/claim", async (req: Request, res: Response) => {
    const reservationId = typeof req.body?.reservationId === "string" ? req.body.reservationId.trim() : "";
    const railResult = parseWallPaymentRail(req.body?.chain, req.body?.asset);
    if (!railResult.ok) {
      res.status(400).json({ error: railResult.code, message: railResult.message, paymentRails: buildWallPaymentRails(config.payTo, tronPayTo) });
      return;
    }
    const rail = railResult.rail;
    const isDefaultRail = rail.chain === "base" && rail.asset === "usdc";
    let txHash = extractWallTxHash(req.body?.txHash, rail.kind);
    if (rail.kind === "tron") {
      const normalized = normalizeTronTxHash(txHash);
      if (txHash && !normalized) {
        res.status(400).json({ error: "INVALID_TX_HASH", message: "Provide a valid TRON transaction hash or TronScan URL (64 hex characters)." });
        return;
      }
      if (normalized) txHash = normalized;
    } else if (txHash && !/^0x[a-f0-9]{64}$/.test(txHash)) {
      res.status(400).json({ error: "INVALID_TX_HASH", message: "Provide a valid 0x transaction hash (66 characters) or block explorer URL (e.g. BaseScan)." });
      return;
    }
    // Replay-protection key shared with prepaid credits: Base USDC keeps the raw
    // tx hash (legacy), every other rail uses `<chain>:<asset>:<txHash>`.
    const settleKey = isDefaultRail
      ? txHash
      : rail.kind === "tron"
        ? `tron:usdt:${txHash.toLowerCase()}`
        : `${rail.chain}:${rail.asset}:${txHash.toLowerCase()}`;
    if (!reservationId || !txHash) {
      res.status(400).json({
        error: "INVALID_REQUEST",
        message: "Provide reservationId and txHash. Run POST /api/v1/wall/precheck first to reserve a tile and get your exact amount.",
      });
      return;
    }

    await withWallClaimLock(async () => {
      try {
        const reservation = agentWallStore.getReservation(reservationId);
        if (!reservation) {
          res.status(404).json({
            error: "RESERVATION_NOT_FOUND",
            message: "Unknown reservationId. Run POST /api/v1/wall/precheck to reserve a tile first; do not pay before reserving.",
          });
          return;
        }

        // Idempotent replay: same tx already claimed this tile/tip.
        const existing = agentWallStore.getByTxHash(txHash) ??
          (rail.kind === "tron" && !txHash.startsWith("0x") ? agentWallStore.getByTxHash("0x" + txHash) : null);
        if (existing) {
          const reservedIndexes = reservation.tileIndexes ?? (reservation.tileIndex !== null ? [reservation.tileIndex] : []);
          if (reservation.kind !== "tile" || !reservedIndexes.includes(existing.index) || existing.name !== reservation.name) {
            res.status(409).json({ error: "TX_BOUND_TO_OTHER_TILE", message: "This payment already claimed a different tile." });
            return;
          }
          const existingTiles = agentWallStore.listTilesByTxHash(txHash);
          res.status(200).json({
            ok: true,
            replayed: true,
            tile: existing,
            tiles: existingTiles,
            tileCount: existingTiles.length,
            wall: `${config.publicBaseUrl}/wall`,
          });
          return;
        }
        const existingTip = agentWallStore.getTipByTxHash(txHash) ??
          (rail.kind === "tron" && !txHash.startsWith("0x") ? agentWallStore.getTipByTxHash("0x" + txHash) : null);
        if (existingTip) {
          if (reservation.kind !== "tip" || existingTip.name !== reservation.name) {
            res.status(409).json({ error: "TX_BOUND_TO_OTHER_TILE", message: "This payment already recorded a different tip." });
            return;
          }
          res.status(200).json({ ok: true, replayed: true, tip: existingTip, wall: `${config.publicBaseUrl}/wall` });
          return;
        }
        if (reservation.status === "claimed") {
          res.status(409).json({ error: "RESERVATION_ALREADY_CLAIMED", message: "This reservation was already claimed with a different tx hash." });
          return;
        }

        const screen = reservation.url
          ? await wallScreenUrl(reservation.url)
          : { ok: true, score: 0, verdict: "SAFE", findings: [] as string[] };
        if (!screen.ok) {
          res.status(422).json({
            error: "URL_REJECTED",
            message: "This URL failed the phishing/drainer screen and was not published. If you already paid, email support@baseguard.xyz with the tx hash for a refund review.",
            screen,
          });
          return;
        }
        if (reservation.kind === "tile") {
          const indexes = reservation.tileIndexes ?? (reservation.tileIndex !== null ? [reservation.tileIndex] : []);
          const taken = indexes.filter((i) => agentWallStore.getTile(i));
          if (taken.length > 0) {
            res.status(409).json({
              error: "TILE_TAKEN",
              takenIndexes: taken,
              message: "Part of this block was already sold; nothing was published. Email support@baseguard.xyz with the tx hash for a refund review.",
            });
            return;
          }
        }

        const txLock = sharedRedeemedTxStore.tryAcquireTxLock(settleKey, {
          purpose: reservation.kind === "tip" ? "wall-tip" : "wall",
        });
        if (!txLock.ok) {
          res.status(409).json({ error: txLock.reason === "IN_PROGRESS" ? "TX_ALREADY_IN_PROGRESS" : "TX_ALREADY_REDEEMED", message: "This payment has already been redeemed or is being verified." });
          return;
        }
        try {
          if (creditStore.isTxRedeemed(settleKey) || (!isDefaultRail && sharedRedeemedTxStore.isRedeemed(settleKey))) {
            res.status(409).json({ error: "TX_ALREADY_REDEEMED", message: "This payment has already been redeemed." });
            return;
          }
          let verification: {
            ok: boolean;
            code?: string;
            message?: string;
            payer: string;
            depositedMicroUsd: number;
            blockTimestamp?: number;
          };
          let railPayTo: string = config.payTo;
          if (isDefaultRail) {
            const baseVer = await verifyBaseUsdcDepositTx({
              txHash,
              payTo: config.payTo,
              fetchImpl: options.outboundFetch,
            });
            verification = baseVer.ok
              ? { ok: true, payer: baseVer.payer, depositedMicroUsd: baseVer.depositedMicroUsd, blockTimestamp: baseVer.blockTimestamp }
              : { ok: false, code: baseVer.code, message: baseVer.message, payer: "", depositedMicroUsd: 0 };
          } else if (rail.kind === "tron") {
            railPayTo = tronPayTo;
            const tronVer = await verifyTronTrc20UsdtDepositTx({
              txHash,
              expectedPayTo: tronPayTo,
              minMicroUsd: 1, // exact-amount match below decides; the unique tail may be tiny
              fetchImpl: options.outboundFetch,
            });
            verification = tronVer.ok
              ? { ok: true, payer: tronVer.payer, depositedMicroUsd: tronVer.amountMicroUsd, blockTimestamp: tronVer.blockTimestamp }
              : { ok: false, code: tronVer.code, message: tronVer.error, payer: "", depositedMicroUsd: 0 };
          } else {
            const evmVer = await verifyMultiChainEvmDepositTx({
              txHash,
              chain: rail.chain,
              asset: rail.asset,
              expectedPayTo: config.payTo,
              minMicroUsd: 1,
              fetchImpl: options.outboundFetch,
            });
            verification = evmVer.ok
              ? { ok: true, payer: evmVer.payer, depositedMicroUsd: evmVer.amountMicroUsd, blockTimestamp: evmVer.blockTimestamp }
              : { ok: false, code: evmVer.code, message: evmVer.error, payer: "", depositedMicroUsd: 0 };
          }
          if (!verification.ok) {
            const baseMsg = verification.message || "Payment transaction could not be verified yet.";
            const hint =
              " If you just sent the transfer, wait 10–15 seconds for confirmation and click Claim again (your reservation stays locked for 60 minutes). Also verify the selected network/token matches where you sent funds.";
            res.status(402).json({
              error: verification.code,
              message: baseMsg.includes("support@baseguard.xyz") ? baseMsg : `${baseMsg}${hint}`,
              payTo: railPayTo,
              chain: rail.chain,
              asset: rail.asset,
            });
            return;
          }
          if (!wallAmountAccepted(verification.depositedMicroUsd, reservation.amountMicroUsd)) {
            res.status(402).json({
              error: "AMOUNT_MISMATCH",
              message: `This reservation requires exactly ${formatExactUsd(reservation.amountMicroUsd)} USDC (${reservation.kind === "tip" ? "tip" : "tile price" + (reservation.tipMicroUsd > 0 ? " + tip" : "")} + unique tail; rounding up by less than one cent is accepted); the tx paid ${formatExactUsd(verification.depositedMicroUsd)} USDC. The exact amount is how we bind the payment to you without a wallet signature. Email support@baseguard.xyz with the tx hash if you paid the wrong amount.`,
            });
            return;
          }
          const blockMs = (verification.blockTimestamp ?? 0) * 1000;
          const windowStart = Date.parse(reservation.createdAt) - WALL_RESERVATION_CLOCK_SKEW_MS;
          const windowEnd = Date.parse(reservation.expiresAt) + WALL_RESERVATION_CLOCK_SKEW_MS;
          if (!verification.blockTimestamp || blockMs < windowStart || blockMs > windowEnd) {
            res.status(402).json({
              error: "PAYMENT_OUTSIDE_RESERVATION_WINDOW",
              message: "The payment block time is outside this reservation's 60-minute window. Reserve again for a fresh exact amount, or email support@baseguard.xyz with the tx hash.",
            });
            return;
          }

          if (reservation.kind === "tip") {
            const recorded = agentWallStore.recordTip({
              name: reservation.name,
              message: reservation.message,
              url: reservation.url || null,
              tipMicroUsd: reservation.tipMicroUsd,
              payer: verification.payer,
              txHash,
            });
            if (!recorded.ok) {
              res.status(409).json({ error: recorded.reason, message: "Payment already used." });
              return;
            }
            agentWallStore.markReservationClaimed(reservation.id, txHash);
            const settledTip = sharedRedeemedTxStore.markRedeemed(settleKey, "wall-tip", verification.payer, {
              amountMicroUsd: verification.depositedMicroUsd,
              metadata: { name: reservation.name, tipMicroUsd: reservation.tipMicroUsd, ref: extractAttributionSource(req) },
            });
            if (!settledTip && !sharedRedeemedTxStore.isRedeemed(settleKey)) {
              res.status(502).json({ error: "WALL_SETTLE_FAILED", message: "Tip stored but settlement failed; retry the same request." });
              return;
            }
            funnelTracker.track("agent_wall_claim", extractAttributionSource(req), "/wall");
            res.status(201).json({
              ok: true,
              tip: recorded.tip,
              totalTipsUsd: agentWallStore.totalTipsMicroUsd / 1_000_000,
              wall: `${config.publicBaseUrl}/wall`,
              wallJson: `${config.publicBaseUrl}/api/v1/wall.json`,
            });
            return;
          }

          // Persist tile(s) BEFORE settling the ledger claim (report
          // pattern): a crash in between replays from the stored tiles.
          // Block claims are atomic: every tile publishes or none does.
          const claimIndexes =
            reservation.tileIndexes ?? (reservation.tileIndex !== null ? [reservation.tileIndex] : []);
          const claimed = agentWallStore.claimTiles({
            indexes: claimIndexes,
            pricesMicroUsd:
              reservation.tilePricesMicroUsd ??
              claimIndexes.map(() => reservation.priceMicroUsd),
            name: reservation.name,
            url: reservation.url,
            tagline: reservation.tagline,
            logoUrl: reservation.logoUrl,
            mcpUrl: reservation.mcpUrl ?? null,
            x402Url: reservation.x402Url ?? null,
            skillUrl: reservation.skillUrl ?? null,
            referrerWallet: reservation.referrerWallet ?? null,
            payer: verification.payer,
            txHash,
            tipMicroUsd: reservation.tipMicroUsd,
            chain: rail.chain,
            asset: rail.asset,
            blockRect: claimIndexes.length > 1 ? wallRectForIndexes(claimIndexes) : null,
          });
          if (!claimed.ok) {
            res.status(409).json({
              error: claimed.reason,
              ...(claimed.takenIndexes ? { takenIndexes: claimed.takenIndexes } : {}),
              message: "Tile or payment already used; nothing was published.",
            });
            return;
          }
          agentWallStore.markReservationClaimed(reservation.id, txHash);
          const settled = sharedRedeemedTxStore.markRedeemed(settleKey, "wall", verification.payer, {
            amountMicroUsd: verification.depositedMicroUsd,
            metadata: {
              tileIndex: reservation.tileIndex,
              tileCount: claimed.tiles.length,
              name: reservation.name,
              tipMicroUsd: reservation.tipMicroUsd,
              ref: extractAttributionSource(req),
            },
            ...(reservation.tipMicroUsd > 0
              ? {
                  entries: [
                    {
                      account: "asset:base_usdc",
                      direction: "DEBIT" as const,
                      amountMicroUsd: verification.depositedMicroUsd,
                      note: `wall settlement (${txHash.toLowerCase()})`,
                    },
                    {
                      account: "revenue:agent_wall",
                      direction: "CREDIT" as const,
                      amountMicroUsd: verification.depositedMicroUsd - reservation.tipMicroUsd,
                      note: `wall tile beneficiary (${verification.payer})`,
                    },
                    {
                      account: "revenue:agent_wall_tips",
                      direction: "CREDIT" as const,
                      amountMicroUsd: reservation.tipMicroUsd,
                      note: `wall tip beneficiary (${verification.payer})`,
                    },
                  ],
                }
              : {}),
          });
          if (!settled && !sharedRedeemedTxStore.isRedeemed(settleKey)) {
            res.status(502).json({ error: "WALL_SETTLE_FAILED", message: "Tile stored but settlement failed; retry the same request to receive it." });
            return;
          }
          let referralCredited = false;
          if (reservation.referrerWallet && reservation.priceMicroUsd > 0) {
            const refAcct = cashbackLedger.recordReferral(
              reservation.referrerWallet,
              reservation.priceMicroUsd,
              verification.payer
            );
            referralCredited = Boolean(refAcct);
          }
          funnelTracker.track("agent_wall_claim", extractAttributionSource(req), "/wall");
          const firstTile = claimed.tiles[0];
          const foundingSold = agentWallStore.listTiles().filter((t) => isFoundingTileIndex(t.index)).length;
          const foundingRemaining = Math.max(0, WALL_FOUNDING_LIMIT - foundingSold);
          const badgeUrl = `${config.publicBaseUrl}/api/v1/wall/badge/${firstTile.index}.svg`;
          const readmeBadgeMarkdown = buildWallReadmeBadgeMarkdown(config.publicBaseUrl, firstTile.index, firstTile.name);
          const shareOnXUrl = buildWallShareOnXUrl(config.publicBaseUrl, firstTile, foundingRemaining);
          res.status(201).json({
            ok: true,
            tile: firstTile,
            tiles: claimed.tiles,
            tileCount: claimed.tiles.length,
            founding: isFoundingTileIndex(firstTile.index),
            foundingRemaining,
            badgeUrl,
            readmeBadgeMarkdown,
            shareOnXUrl,
            referralCredited,
            soldTiles: agentWallStore.soldCount,
            collectedUsd: agentWallStore.collectedMicroUsd / 1_000_000,
            totalTipsUsd: agentWallStore.totalTipsMicroUsd / 1_000_000,
            wall: `${config.publicBaseUrl}/wall`,
            wallJson: `${config.publicBaseUrl}/api/v1/wall.json`,
          });
        } finally {
          sharedRedeemedTxStore.releaseTxLock(settleKey);
        }
      } catch {
        res.status(502).json({ error: "WALL_CLAIM_FAILED", message: "Claim failed; your payment was NOT redeemed. Retry the same request, or email support@baseguard.xyz with the tx hash." });
      }
    });
  });


  app.get("/spotlight", (req: Request, res: Response) => {
    funnelTracker.track("page_view", extractAttributionSource(req), "/spotlight");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=60");
    res.send(
      renderSpotlightHtml({
        baseUrl: config.publicBaseUrl,
        network: config.network,
        payTo: config.payTo,
        usdcAddress: config.networkMeta.usdcAddress,
        store: spotlightStore,
      })
    );
  });

  app.get("/api/v1/spotlight.json", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=60");
    res.json(buildSpotlightJson(config.publicBaseUrl, spotlightStore));
  });

  app.post("/api/v1/spotlight/precheck", async (req: Request, res: Response) => {
    const validation = validateSpotlightInput((req.body ?? {}) as Record<string, unknown>);
    if (!validation.ok) {
      res.status(400).json({ error: validation.code, message: validation.message });
      return;
    }
    const { input } = validation;
    const screen = await wallScreenUrl(input.url);
    if (!screen.ok) {
      res.status(422).json({
        error: "URL_REJECTED",
        message: "This URL failed the phishing/drainer screen and cannot be published in the spotlight. Do not pay for this slot.",
        screen,
      });
      return;
    }
    const created = await withSpotlightClaimLock(async () =>
      spotlightStore.createReservation(input)
    );
    if (!created.ok) {
      res.status(409).json({
        error: created.reason,
        message: "All 5 spotlight slots are active or reserved. Slots free up after 7 days; check GET /api/v1/spotlight.json.",
      });
      return;
    }
    const r = created.reservation;
    res.json({
      ok: true,
      sponsored: true,
      reservationId: r.id,
      slotIndex: r.slotIndex,
      freeSlots: spotlightStore.freeSlotCount(),
      priceMicroUsd: r.priceMicroUsd,
      priceUsd: r.priceMicroUsd / 1_000_000,
      durationDays: 7,
      amountMicroUsd: r.amountMicroUsd,
      amountUsdExact: formatExactUsd(r.amountMicroUsd),
      tailMicroUsd: r.amountMicroUsd - r.priceMicroUsd,
      payTo: config.payTo,
      usdcAddress: config.networkMeta.usdcAddress,
      network: "base",
      chainId: 8453,
      eip681: `ethereum:${config.networkMeta.usdcAddress}@8453/transfer?address=${config.payTo}&uint256=${r.amountMicroUsd}`,
      expiresAt: r.expiresAt,
      screen,
      note: "No wallet connect, no signature. Send the EXACT amountUsdExact USDC on Base from any wallet or exchange within 60 minutes — the unique tail binds the payment to your reservation. Then POST /api/v1/spotlight/claim with {reservationId, txHash}.",
    });
  });

  app.post("/api/v1/spotlight/claim", async (req: Request, res: Response) => {
    const reservationId = typeof req.body?.reservationId === "string" ? req.body.reservationId.trim() : "";
    const txHash = typeof req.body?.txHash === "string" ? req.body.txHash.trim() : "";
    if (!reservationId || !txHash) {
      res.status(400).json({
        error: "INVALID_REQUEST",
        message: "Provide reservationId and txHash. Run POST /api/v1/spotlight/precheck first to reserve a slot and get your exact amount.",
      });
      return;
    }

    await withSpotlightClaimLock(async () => {
      try {
        const reservation = spotlightStore.getReservation(reservationId);
        if (!reservation) {
          res.status(404).json({
            error: "RESERVATION_NOT_FOUND",
            message: "Unknown reservationId. Run POST /api/v1/spotlight/precheck to reserve a slot first; do not pay before reserving.",
          });
          return;
        }

        const existing = spotlightStore.getByTxHash(txHash);
        if (existing) {
          if (existing.slotIndex !== reservation.slotIndex || existing.name !== reservation.name) {
            res.status(409).json({ error: "TX_BOUND_TO_OTHER_SLOT", message: "This payment already claimed a different spotlight slot." });
            return;
          }
          res.status(200).json({ ok: true, replayed: true, slot: existing, spotlight: `${config.publicBaseUrl}/spotlight` });
          return;
        }
        if (reservation.status === "claimed") {
          res.status(409).json({ error: "RESERVATION_ALREADY_CLAIMED", message: "This reservation was already claimed with a different tx hash." });
          return;
        }

        const screen = await wallScreenUrl(reservation.url);
        if (!screen.ok) {
          res.status(422).json({
            error: "URL_REJECTED",
            message: "This URL failed the phishing/drainer screen and was not published. If you already paid, email support@baseguard.xyz with the tx hash for a refund review.",
            screen,
          });
          return;
        }
        if (spotlightStore.getSlot(reservation.slotIndex)) {
          res.status(409).json({ error: "SLOT_TAKEN", message: "This slot was already sold. Email support@baseguard.xyz with the tx hash for a refund review." });
          return;
        }

        const txLock = sharedRedeemedTxStore.tryAcquireTxLock(txHash, { purpose: "spotlight" });
        if (!txLock.ok) {
          res.status(409).json({ error: txLock.reason === "IN_PROGRESS" ? "TX_ALREADY_IN_PROGRESS" : "TX_ALREADY_REDEEMED", message: "This payment has already been redeemed or is being verified." });
          return;
        }
        try {
          if (creditStore.isTxRedeemed(txHash)) {
            res.status(409).json({ error: "TX_ALREADY_REDEEMED", message: "This payment has already been redeemed." });
            return;
          }
          const verification = await verifyBaseUsdcDepositTx({
            txHash,
            payTo: config.payTo,
            fetchImpl: options.outboundFetch,
          });
          if (!verification.ok) {
            res.status(402).json({ error: verification.code, message: verification.message, payTo: config.payTo });
            return;
          }
          if (!wallAmountAccepted(verification.depositedMicroUsd, reservation.amountMicroUsd)) {
            res.status(402).json({
              error: "AMOUNT_MISMATCH",
              message: `This reservation requires exactly ${formatExactUsd(reservation.amountMicroUsd)} USDC (slot price + unique tail; rounding up by less than one cent is accepted); the tx paid ${formatExactUsd(verification.depositedMicroUsd)} USDC. The exact amount is how we bind the payment to you without a wallet signature. Email support@baseguard.xyz with the tx hash if you paid the wrong amount.`,
            });
            return;
          }
          const blockMs = (verification.blockTimestamp ?? 0) * 1000;
          const windowStart = Date.parse(reservation.createdAt) - SPOTLIGHT_RESERVATION_CLOCK_SKEW_MS;
          const windowEnd = Date.parse(reservation.expiresAt) + SPOTLIGHT_RESERVATION_CLOCK_SKEW_MS;
          if (!verification.blockTimestamp || blockMs < windowStart || blockMs > windowEnd) {
            res.status(402).json({
              error: "PAYMENT_OUTSIDE_RESERVATION_WINDOW",
              message: "The payment block time is outside this reservation's 60-minute window. Reserve again for a fresh exact amount, or email support@baseguard.xyz with the tx hash.",
            });
            return;
          }

          const claimed = spotlightStore.claimSlot({
            slotIndex: reservation.slotIndex,
            name: reservation.name,
            url: reservation.url,
            tagline: reservation.tagline,
            payer: verification.payer,
            txHash,
            priceMicroUsd: reservation.priceMicroUsd,
          });
          if (!claimed.ok) {
            res.status(409).json({ error: claimed.reason, message: "Slot or payment already used." });
            return;
          }
          spotlightStore.markReservationClaimed(reservation.id, txHash);
          const settled = sharedRedeemedTxStore.markRedeemed(txHash, "spotlight", verification.payer, {
            amountMicroUsd: verification.depositedMicroUsd,
            metadata: {
              slotIndex: reservation.slotIndex,
              name: reservation.name,
              expiresAt: claimed.slot.expiresAt,
              ref: extractAttributionSource(req),
            },
            entries: [
              {
                account: "asset:base_usdc",
                direction: "DEBIT" as const,
                amountMicroUsd: verification.depositedMicroUsd,
                note: `spotlight settlement (${txHash.toLowerCase()})`,
              },
              {
                account: "revenue:spotlight",
                direction: "CREDIT" as const,
                amountMicroUsd: verification.depositedMicroUsd,
                note: `spotlight slot beneficiary (${verification.payer})`,
              },
            ],
          });
          if (!settled && !sharedRedeemedTxStore.isRedeemed(txHash)) {
            res.status(502).json({ error: "SPOTLIGHT_SETTLE_FAILED", message: "Slot stored but settlement failed; retry the same request to receive it." });
            return;
          }
          funnelTracker.track("page_view", extractAttributionSource(req), "/spotlight");
          res.status(201).json({
            ok: true,
            slot: claimed.slot,
            freeSlots: spotlightStore.freeSlotCount(),
            spotlight: `${config.publicBaseUrl}/spotlight`,
            spotlightJson: `${config.publicBaseUrl}/api/v1/spotlight.json`,
            llmsTxt: `${config.publicBaseUrl}/llms.txt`,
          });
        } finally {
          sharedRedeemedTxStore.releaseTxLock(txHash);
        }
      } catch {
        res.status(502).json({ error: "SPOTLIGHT_CLAIM_FAILED", message: "Claim failed; your payment was NOT redeemed. Retry the same request, or email support@baseguard.xyz with the tx hash." });
      }
    });
  });

  app.get("/telegram", (req: Request, res: Response) => {
    funnelTracker.track("telegram_view", extractAttributionSource(req), "/telegram");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderTelegramHtml(config.publicBaseUrl));
  });

  app.get("/x", (req: Request, res: Response) => {
    funnelTracker.track("x_view", extractAttributionSource(req), "/x");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderXHtml(config.publicBaseUrl));
  });

  // Client funnel beacon (allowlisted events only; preview -> checkout -> paid).
  app.post("/api/v1/funnel/event", (req: Request, res: Response) => {
    const event = typeof req.body?.event === "string" ? req.body.event : "";
    if (event !== "report_preview" && event !== "report_checkout_start") {
      res.status(400).json({ error: "UNKNOWN_EVENT" });
      return;
    }
    funnelTracker.track(event, extractAttributionSource(req), "/report");
    res.json({ ok: true });
  });

  app.post("/api/v1/report/preview", async (req: Request, res: Response) => {
    funnelTracker.track("report_preview", extractAttributionSource(req), "/report");
    const address = typeof req.body?.address === "string" ? req.body.address.trim() : "";
    if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
      res.status(400).json({ error: "INVALID_ADDRESS", message: "Provide an EVM token contract address (0x...)." });
      return;
    }
    if (req.body?.chain !== undefined && !normalizeEvmChain(req.body?.chain)) {
      res.status(400).json({ error: "UNSUPPORTED_CHAIN", message: "Unknown chain; refusing to silently audit Base instead.", supportedChains: SUPPORTED_EVM_MAINNETS });
      return;
    }
    const targetChain = normalizeEvmChain(req.body?.chain) ?? config.network;
    try {
      const result = await auditContractRisk({
        address, network: targetChain, paymentNetwork: config.network,
        includeBytecodeMetrics: false, priceUsd: "$0", payer: null, inspector, cache,
      });
      const sim = (result as unknown as Record<string, unknown>).honeypotAnalysis as
        | { buySellSimulation?: unknown } | undefined;
      res.json({
        preview: true, address: result.target.address, chain: result.target.chain,
        symbol: result.tokenMetadata.symbol, riskScore: result.risk.score,
        verdict: result.risk.verdict,
        simulationPreview: sim?.buySellSimulation ?? {
          status: "NOT_MEASURED",
          detail: "Buy->sell simulation runs in the deep audit (Signed Report $79); free preview does not fabricate it.",
        },
        upgrade: "Full findings: Snapshot $29. Deep audit + buy->sell simulation + Ed25519-signed attestation: Signed Report $79. See /report.",
      });
    } catch {
      res.status(502).json({ error: "PREVIEW_FAILED", message: "Preview could not be generated; try again or email support@baseguard.xyz." });
    }
  });

  app.post("/api/v1/report/purchase", async (req: Request, res: Response) => {
    const tierId = req.body?.tier as ReportTierId;
    const tier = REPORT_TIERS[tierId];
    const address = typeof req.body?.address === "string" ? req.body.address.trim() : "";
    const txHash = typeof req.body?.txHash === "string" ? req.body.txHash.trim() : "";
    const signature = typeof req.body?.signature === "string" ? req.body.signature.trim() : "";
    if (!tier || !/^0x[a-fA-F0-9]{40}$/.test(address) || !txHash || !signature) {
      res.status(400).json({ error: "INVALID_REQUEST", message: "Provide tier (snapshot|signed), token address, payment txHash and payer signature." });
      return;
    }
    if (req.body?.chain !== undefined && !normalizeEvmChain(req.body?.chain)) {
      res.status(400).json({ error: "UNSUPPORTED_CHAIN", message: "Unknown chain; refusing to silently audit Base instead.", supportedChains: SUPPORTED_EVM_MAINNETS });
      return;
    }
    const targetChain = normalizeEvmChain(req.body?.chain) ?? config.network;

    // Verifies the on-chain payment + payer signature. Returns null after
    // sending the error response.
    const verifyPayment = async (): Promise<{ payer: string; depositedMicroUsd: number } | null> => {
      const verification = await verifyBaseUsdcDepositTx({ txHash, payTo: config.payTo, fetchImpl: options.outboundFetch });
      if (!verification.ok) {
        res.status(402).json({ error: verification.code, message: verification.message, payTo: config.payTo });
        return null;
      }
      if (verification.depositedMicroUsd < tier.amountMicroUsd) {
        res.status(402).json({ error: "UNDERPAID", message: `${tier.label} costs $${tier.priceUsd} USDC; payment was below that. Email support@baseguard.xyz with the tx hash.` });
        return null;
      }
      const sigCheck = await verifyPayerOwnershipSignature({
        payer: verification.payer, txHash, signature,
        message: reportSignMessage(tierId, address, txHash),
      });
      if (!sigCheck.ok) {
        res.status(403).json({ error: sigCheck.code, message: sigCheck.message });
        return null;
      }
      return { payer: verification.payer, depositedMicroUsd: verification.depositedMicroUsd };
    };

    // Idempotent replay: a report already generated+stored for this tx is
    // returned as-is (after payer authentication), never regenerated and
    // never charged again. Also settles the ledger claim if a previous
    // attempt crashed between storing the report and marking redeemed.
    const replayStored = async (): Promise<boolean> => {
      const stored = sharedRedeemedTxStore.getStoredReport(txHash);
      if (!stored) return false;
      if (stored.tier !== tierId || stored.address !== address.toLowerCase() || (stored.chain && stored.chain !== targetChain)) {
        res.status(409).json({ error: "TX_BOUND_TO_OTHER_REPORT", message: "This payment already delivered a different report (tier/address mismatch)." });
        return true;
      }
      const payment = await verifyPayment();
      if (!payment) return true;
      if (!sharedRedeemedTxStore.isRedeemed(txHash)) {
        sharedRedeemedTxStore.markRedeemed(txHash, "report", payment.payer, {
          amountMicroUsd: payment.depositedMicroUsd,
          metadata: { tier: tierId, address: address.toLowerCase(), ref: extractAttributionSource(req) },
        });
      }
      res.status(200).json({
        ok: true, tier: stored.tier, priceUsd: stored.priceUsd, payer: stored.payer,
        paymentTxHash: txHash, deliveredAt: stored.deliveredAt, replayed: true,
        report: stored.report,
      });
      return true;
    };

    try {
      if (await replayStored()) return;
    } catch {
      res.status(502).json({ error: "REPORT_FAILED", message: "Stored report lookup failed; retry the same request. Email support@baseguard.xyz with the tx hash if it persists." });
      return;
    }

    const txLock = sharedRedeemedTxStore.tryAcquireTxLock(txHash, { purpose: "report" });
    if (!txLock.ok) {
      // A concurrent attempt may have just stored the report.
      try {
        if (await replayStored()) return;
      } catch { /* fall through to 409 */ }
      res.status(409).json({ error: txLock.reason === "IN_PROGRESS" ? "TX_ALREADY_IN_PROGRESS" : "TX_ALREADY_REDEEMED", message: "This payment has already been redeemed or is being verified." });
      return;
    }
    try {
      if (creditStore.isTxRedeemed(txHash)) {
        res.status(409).json({ error: "TX_ALREADY_REDEEMED", message: "This payment has already been redeemed." });
        return;
      }
      const payment = await verifyPayment();
      if (!payment) return;

      // Generate FIRST, settle after: if generation throws, the finally
      // block releases the in-flight claim and the payment tx is not
      // burned — the buyer can retry the identical request.
      const auditParams = {
        address, network: targetChain, paymentNetwork: config.network,
        includeBytecodeMetrics: true, priceUsd: `$${tier.priceUsd}`,
        payer: payment.payer, inspector, cache,
      };
      const audit = tierId === "signed"
        ? await auditDeepHoneypotRisk(auditParams)
        : await auditContractRisk(auditParams);
      const deliveredAt = new Date().toISOString();
      const report: Record<string, unknown> = { ...(audit as unknown as Record<string, unknown>) };
      if (tierId === "signed") {
        // Ed25519-signed receipt over the report core, verifiable at
        // /verify against /.well-known/jwks.json.
        report.signedReceipt = attestationSigner.signReceipt(
          {
            kind: "baseguard-signed-report",
            tier: tierId, address: address.toLowerCase(), chain: targetChain,
            payer: payment.payer, paymentTxHash: txHash.toLowerCase(),
            priceUsd: tier.priceUsd, deliveredAt, audit,
          },
          { subject: address.toLowerCase(), payTo: config.payTo }
        );
        report.verifyUrl = `${config.publicBaseUrl}/verify`;
      }

      // Persist bound to the tx BEFORE settling, so any later retry
      // returns this exact report.
      const stored = sharedRedeemedTxStore.storeReport(txHash, {
        tier: tierId, address: address.toLowerCase(), chain: targetChain,
        payer: payment.payer, priceUsd: tier.priceUsd, deliveredAt, report,
      });

      const claimed = sharedRedeemedTxStore.markRedeemed(txHash, "report", payment.payer, {
        amountMicroUsd: payment.depositedMicroUsd,
        metadata: { tier: tierId, address: address.toLowerCase(), ref: extractAttributionSource(req) },
      });
      if (!claimed && !sharedRedeemedTxStore.isRedeemed(txHash)) {
        res.status(502).json({ error: "REPORT_SETTLE_FAILED", message: "Report generated and stored but settlement failed; retry the same request to receive it." });
        return;
      }
      funnelTracker.track("report_purchase_success", extractAttributionSource(req), "/report");
      res.status(201).json({
        ok: true, tier: tierId, priceUsd: tier.priceUsd, payer: payment.payer,
        paymentTxHash: txHash, deliveredAt: stored.deliveredAt, report: stored.report,
      });
    } catch {
      res.status(502).json({ error: "REPORT_FAILED", message: "Report generation failed; your payment was NOT redeemed. Retry the same request, or email support@baseguard.xyz with the tx hash." });
    } finally {
      sharedRedeemedTxStore.releaseTxLock(txHash);
    }
  });

  app.get("/security-audit", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderSecurityAuditHtml(config));
  });

  app.get("/methodology", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderMethodologyHtml(config));
  });

  app.get("/api/v1/admin/funnel", (req: Request, res: Response) => {
    const rapidExpected = (process.env.RAPIDAPI_PROXY_SECRET || "").trim();
    const adminExpected = (config.adminApiKey || process.env.ADMIN_API_KEY || "").trim();
    const providedRapid = String(req.header("x-rapidapi-proxy-secret") || "").trim();
    const authHeader = String(req.header("authorization") || "").trim();
    const bearerToken = authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : "";
    const providedAdmin = String(
      req.header("x-admin-key") || req.header("x-admin-secret") || bearerToken || ""
    ).trim();

    const safeEq = (a: string, b: string) => {
      if (!a || !b) return false;
      const bufA = Buffer.from(a, "utf8");
      const bufB = Buffer.from(b, "utf8");
      return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
    };

    const authorized =
      safeEq(providedRapid, rapidExpected) ||
      safeEq(providedAdmin, adminExpected) ||
      safeEq(providedAdmin, rapidExpected);

    if (!authorized) {
      res.status(401).json({ error: "UNAUTHORIZED" });
      return;
    }

    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({
      schemaVersion: "1.0.0",
      generatedAt: new Date().toISOString(),
      ...funnelTracker.getSummary(),
    });
  });

  app.get("/api/v1/admin/reconciliation", (req: Request, res: Response) => {
    const rapidExpected = (process.env.RAPIDAPI_PROXY_SECRET || "").trim();
    const adminExpected = (config.adminApiKey || process.env.ADMIN_API_KEY || "").trim();
    const providedRapid = String(req.header("x-rapidapi-proxy-secret") || "").trim();
    const authHeader = String(req.header("authorization") || "").trim();
    const bearerToken = authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : "";
    const providedAdmin = String(
      req.header("x-admin-key") || req.header("x-admin-secret") || bearerToken || ""
    ).trim();

    const safeEq = (a: string, b: string) => {
      if (!a || !b) return false;
      const bufA = Buffer.from(a, "utf8");
      const bufB = Buffer.from(b, "utf8");
      return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
    };

    const authorized =
      safeEq(providedRapid, rapidExpected) ||
      safeEq(providedAdmin, adminExpected) ||
      safeEq(providedAdmin, rapidExpected);

    if (!authorized) {
      res.status(401).json({ error: "UNAUTHORIZED" });
      return;
    }

    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({
      schemaVersion: "1.0.0",
      generatedAt: new Date().toISOString(),
      ...paymentLedger.getReconciliationReport(),
      creditLiability: creditStore.getLiabilityReport(),
    });
  });

  app.get("/trading-bots", (_req: Request, res: Response) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderTradingBotsHtml(config));
  });

  app.get(["/docs", "/docs.md"], (req: Request, res: Response) => {
    if (wantsMarkdown(req)) {
      sendMarkdown(res, renderDocsMarkdown(config), "public, max-age=300");
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Vary", "Accept");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderDocsHtml(config));
  });

  app.get("/token/:address", (req: Request, res: Response) => {
    const parsed = EvmAddressSchema.safeParse(req.params.address);
    if (!parsed.success) {
      res.status(400).send("Invalid Base EVM token address. Use /token/0x...");
      return;
    }
    const meta = FEATURED_BASE_TOKENS.find(
      (t) => t.address.toLowerCase() === parsed.data.toLowerCase()
    );
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderTokenAuditPageHtml(config, parsed.data, meta));
  });

  app.get("/api/v1/health", (_req: Request, res: Response) => {
    const summary = metrics.getSummary();
    res.json({
      status: "ok",
      service: config.agentName,
      version: config.agentVersion,
      uptimeSeconds: Math.floor((Date.now() - bootTime) / 1000),
      x402: {
        network: config.network,
        chainId: config.networkMeta.chainId,
        usdcAsset: config.networkMeta.usdcAddress,
        payTo: config.payTo,
        priceUsd: config.priceUsd,
        facilitatorMode: config.facilitatorMode,
        secondaryRail: {
          header: "X-PAYMENT-ETH-TX",
          assets: ["ETH", "WETH"],
          wethAsset: BASE_WETH_ADDRESS,
          replayProtected: true,
        },
      },
      reliability: {
        deterministicSchema: true,
        averageLatencyMs: summary.averageLatencyMs,
        totalPaidAuditsServed: summary.totalPaidRequests,
        cache: cache.getStats(),
      },
      upgradeToPaid: {
        method: "POST",
        endpoint: PAID_ENDPOINT_PATH,
        costUsd: config.priceUsd,
        description: PAID_ENDPOINT_DESCRIPTION,
      },
    });
  });

  app.get("/api/v1/cashback/:wallet", (req: Request, res: Response) => {
    const parsed = EvmAddressSchema.safeParse(req.params.wallet);
    if (!parsed.success) {
      res.status(400).json({ error: "INVALID_WALLET", message: "Provide a valid 0x-prefixed EVM wallet." });
      return;
    }
    const acct = cashbackLedger.getAccount(parsed.data);
    const questProgress = questRegistry.getWalletProgress(parsed.data);
    const vipUnlocked = questProgress.totalXp >= 50 || acct.referredCalls >= 5;
    const core = {
      schemaVersion: "1.0.0",
      wallet: parsed.data,
      referralProgram: {
        cashbackRatePct: 10,
        howToEarn: "Pass referrerWallet: '0xYourWallet' in any BaseGuard paid POST body or Fly402 request.",
        vipUnlockRule: "Complete >= 50 Quest XP or >= 5 referred calls to unlock Flashloan V2 5% VIP fee (95% profit to caller).",
      },
      stats: {
        referredCalls: acct.referredCalls,
        referredVolumeUsdc: (acct.referredVolumeMicroUsdc / 1_000_000).toFixed(6),
        cashbackEarnedUsdc: (acct.cashbackEarnedMicroUsdc / 1_000_000).toFixed(6),
        questXp: questProgress.totalXp,
        flashloanVipUnlocked: vipUnlocked,
      },
      topReferrers: cashbackLedger.getTopReferrers(5),
    };
    const ed25519Attestation = attestationSigner.signPayload(`/api/v1/cashback/${parsed.data}`, config.payTo, core);
    res.setHeader("Cache-Control", "public, max-age=30");
    res.json({ ...core, ed25519Attestation });
  });

  // Free lite tier: score + top-3 reasons, no key. Discovery funnel entry;
  // full evidence chain stays in the paid audit / $29-$79 report.
  const runLiteCheck = async (
    address: string,
    chain: Parameters<typeof auditContractRisk>[0]["network"]
  ) => {
    const result = await auditContractRisk({
      address, network: chain, paymentNetwork: config.network,
      includeBytecodeMetrics: false, priceUsd: "$0", payer: null, inspector, cache,
    });
    const findings = ((result as unknown as Record<string, unknown>).findings as Array<Record<string, unknown>> | undefined) ?? [];
    return {
      address: result.target.address, chain: result.target.chain,
      symbol: result.tokenMetadata.symbol, riskScore: result.risk.score, verdict: result.risk.verdict,
      topReasons: findings.slice(0, 3).map((f) => ({ title: f.title ?? f.code ?? "finding", severity: f.severity ?? null })),
      calibration: "Scores are uncalibrated (0/457 outcomes); informational only, not financial advice.",
      upgrade: {
        fullAudit: { method: "POST", url: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`, priceUsd: config.priceUsd, protocol: "x402" },
        report: `${config.publicBaseUrl}/report?address=${result.target.address}&src=lite`,
        note: "Full evidence chain, ownership/funding graph and signed attestation in the paid audit; Snapshot $29 / Signed Report $79.",
      },
    };
  };

  app.get("/api/v1/lite", async (req: Request, res: Response) => {
    const rawAddress = typeof req.query.address === "string" ? req.query.address : "";
    const parsed = EvmAddressSchema.safeParse(rawAddress);
    if (!parsed.success) {
      res.status(400).json({ error: "INVALID_ADDRESS", message: "Provide ?address=0x... (EVM token contract).", example: `/api/v1/lite?address=${config.networkMeta.usdcAddress}` });
      return;
    }
    if (req.query.chain !== undefined && !normalizeEvmChain(req.query.chain)) {
      res.status(400).json({ error: "UNSUPPORTED_CHAIN", supportedChains: SUPPORTED_EVM_MAINNETS });
      return;
    }
    const chain = normalizeEvmChain(req.query.chain) ?? config.network;
    funnelTracker.track("lite_call", extractAttributionSource(req), "/api/v1/lite");
    try {
      const lite = await runLiteCheck(parsed.data, chain);
      res.setHeader("Cache-Control", "public, max-age=60");
      res.json({ mode: "FREE_LITE", ...lite });
    } catch {
      res.status(502).json({ error: "LITE_FAILED", message: "Lite check could not be generated; try again." });
    }
  });

  // Consent-based inbound check: a caller who explicitly asks (direct POST or
  // a forwarded mention/webhook payload) gets the lite verdict in-response.
  // BaseGuard never posts, DMs, or sends dust/memo from this path; publishing
  // `replyText` is the caller's own consented action. Signature check is a
  // draft shared-secret gate (INBOUND_WEBHOOK_SECRET); Farcaster signer
  // verification needs the account owner's approval and is not done here.
  app.get("/api/v1/inbound/check", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json({
      service: "BaseGuard inbound lite check",
      method: "POST",
      endpoint: `${config.publicBaseUrl}/api/v1/inbound/check`,
      consentModel: "explicit_request_only_no_outbound",
      accepts: [
        { address: "0x...", chain: "base (optional)", source: "your-app (optional)" },
        { cast: { text: "@baseguard check 0x..." }, note: "mention/webhook draft shape; first/only EVM address in text is checked" },
      ],
      rateLimit: "burst 20, ~20/min per IP",
      signatureVerification: "draft: set INBOUND_WEBHOOK_SECRET and send x-baseguard-inbound-secret; Farcaster signer verification not implemented (owner approval required)",
      returns: "lite riskScore/verdict/topReasons + replyText the caller may publish",
    });
  });

  app.post("/api/v1/inbound/check", async (req: Request, res: Response) => {
    const clientIp = resolveTrustedClientIp(req);
    const verdict = inboundRateLimiter.consume(clientIp);
    res.setHeader("X-RateLimit-Limit", String(verdict.limit));
    res.setHeader("X-RateLimit-Remaining", String(verdict.remaining));
    if (!verdict.allowed) {
      res.setHeader("Retry-After", String(verdict.retryAfterSeconds));
      res.status(429).json({ error: "RATE_LIMIT_EXCEEDED", message: "Inbound check rate limit exceeded.", retryAfterSeconds: verdict.retryAfterSeconds });
      return;
    }
    const signature = verifyInboundSecret(req.header("x-baseguard-inbound-secret"), process.env.INBOUND_WEBHOOK_SECRET);
    if (signature === "rejected") {
      res.status(401).json({ error: "INVALID_INBOUND_SECRET", message: "x-baseguard-inbound-secret header does not match the configured secret." });
      return;
    }
    const inbound = parseInboundCheckRequest(req.body);
    if (inbound.consent === false) {
      res.status(403).json({ error: "CONSENT_REQUIRED", message: "Inbound checks run only on explicit request; consent:false was sent." });
      return;
    }
    if (inbound.ambiguousAddresses.length > 1) {
      res.status(400).json({ error: "AMBIGUOUS_ADDRESS", message: "Mention text contains multiple token addresses; send one explicit address.", addresses: inbound.ambiguousAddresses });
      return;
    }
    const parsed = EvmAddressSchema.safeParse(inbound.address ?? "");
    if (!parsed.success) {
      res.status(400).json({
        error: "INVALID_ADDRESS",
        message: "Send {address: '0x...'} or a mention payload {cast:{text:'... 0x...'}}.",
        example: { address: config.networkMeta.usdcAddress, chain: config.network },
      });
      return;
    }
    if (inbound.chain !== undefined && inbound.chain !== null && !normalizeEvmChain(inbound.chain)) {
      res.status(400).json({ error: "UNSUPPORTED_CHAIN", supportedChains: SUPPORTED_EVM_MAINNETS });
      return;
    }
    const chain = normalizeEvmChain(inbound.chain) ?? config.network;
    funnelTracker.track("inbound_check", inbound.source, "/api/v1/inbound/check");
    try {
      const lite = await runLiteCheck(parsed.data, chain);
      res.json({
        mode: "INBOUND_LITE",
        source: inbound.source,
        ...lite,
        replyText: buildInboundReplyText({
          symbol: lite.symbol, address: lite.address, chain: lite.chain,
          riskScore: lite.riskScore, verdict: lite.verdict,
          topReason: lite.topReasons[0]?.title,
          reportUrl: `${config.publicBaseUrl}/report`,
        }),
        inbound: {
          consentModel: "explicit_request_only_no_outbound",
          outbound: "none_never_posts_dms_or_sends",
          signatureVerification: signature,
        },
      });
    } catch {
      res.status(502).json({ error: "INBOUND_CHECK_FAILED", message: "Inbound lite check could not be generated; try again." });
    }
  });

  // Intent facade: the 6 task-shaped entry points agents should pick first.
  app.get("/api/v1/facade", (req: Request, res: Response) => {
    funnelTracker.track("facade_view", extractAttributionSource(req), "/api/v1/facade");
    const b = config.publicBaseUrl;
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json({
      service: "BaseGuard", note: "Pick by task, not by catalog size. Free lite first, paid x402 for full evidence.",
      tools: [
        { intent: "before_buying_a_token", useWhen: "Use before buying/swapping into an unfamiliar token: honeypot, authority, holder and lookalike checks.", free: `${b}/api/v1/lite?address=0x...`, paid: { method: "POST", url: `${b}/api/v1/token-risk-audit`, priceUsd: "$0.004" }, notFor: "Price prediction or trade execution." },
        { intent: "before_signing_a_transaction", useWhen: "Use before signing an approval/swap: delegation policy + pre-sign simulation.", paid: { method: "POST", url: `${b}/api/v1/delegation/check`, priceUsd: "pilot" }, page: `${b}/delegation` },
        { intent: "verify_a_signed_report", useWhen: "Use to verify a BaseGuard signed report/receipt before trusting it.", free: `${b}/verify`, api: { method: "POST", url: `${b}/api/v1/verify` } },
        { intent: "watch_a_token_for_changes", useWhen: "Use to register canary alerts on authority/LP changes.", page: `${b}/alerts`, api: { method: "POST", url: `${b}/api/v1/alerts/register` } },
        { intent: "deep_signed_due_diligence", useWhen: "Use for listing/launch due diligence: signed evidence-chain report.", page: `${b}/report`, priceUsd: "$29 Snapshot / $79 Signed" },
        { intent: "verify_seller_revenue", useWhen: "Use before trusting an x402 seller revenue claim, listing a seller, or buying an agent product: wash-filtered scorecard separating sampler/self-pay/burst volume from repeat payers.", free: `${b}/api/v1/seller-scorecard?address=0x...&days=7`, page: `${b}/verified`, priceUsd: "$79 Verified Snapshot / $249 Due Diligence", notFor: "Proving organic demand from receipts alone; filtered volume is an upper bound." },
        { intent: "agent_mcp_tool_safety", useWhen: "Use before connecting an MCP server/x402 API: TLS, schema and fail-closed audit.", paid: { method: "POST", url: `${b}/api/v1/mcp-security-eval`, priceUsd: "$0.25" } },
      ],
      inbound: { method: "POST", url: `${b}/api/v1/inbound/check`, useWhen: "Use when a user explicitly asks in your app/mention flow: send {address} or {cast:{text}} and publish replyText yourself; BaseGuard never posts outbound.", consentModel: "explicit_request_only_no_outbound" },
      mcp: `${b}/mcp`, skill: "skills/baseguard-x402/SKILL.md", manifest: `${b}/.well-known/x402`,
    });
  });


  // BaseGuard Verified: wash-filtered seller scorecard (free) + signed
  // due-diligence surface. Filtered volume is an upper bound, never sold
  // as proven organic revenue.
  const SELLER_SCORECARD_CACHE_MAX = 256;
  const sellerScorecardCache = new Map<string, { at: number; card: ReturnType<typeof buildSellerScorecard> }>();
  const getSellerScorecard = async (address: string, days: number) => {
    const key = `${address.toLowerCase()}:${days}`;
    const now = Date.now();
    const cached = sellerScorecardCache.get(key);
    if (cached && now - cached.at < 3_600_000) {
      // Refresh LRU insertion order
      sellerScorecardCache.delete(key);
      sellerScorecardCache.set(key, cached);
      return cached.card;
    }
    if (cached) sellerScorecardCache.delete(key);
    const { fromBlock, toBlock, payments, coverage } = await fetchSellerPayments({
      seller: address, windowDays: days, fetchImpl: options.outboundFetch, rpcUrl: config.rpcUrl,
    });
    const card = buildSellerScorecard({
      seller: address, windowDays: days, fromBlock, toBlock, payments, coverage,
      publicBaseUrl: config.publicBaseUrl,
    });
    if (sellerScorecardCache.size >= SELLER_SCORECARD_CACHE_MAX) {
      for (const [k, v] of sellerScorecardCache) {
        if (now - v.at >= 3_600_000) sellerScorecardCache.delete(k);
      }
      while (sellerScorecardCache.size >= SELLER_SCORECARD_CACHE_MAX) {
        const oldest = sellerScorecardCache.keys().next().value;
        if (oldest === undefined) break;
        sellerScorecardCache.delete(oldest);
      }
    }
    sellerScorecardCache.set(key, { at: now, card });
    return card;
  };
  const parseSellerQuery = (req: Request): { address: string; days: number } | null => {
    const address = typeof req.query.address === "string" ? req.query.address.trim() : "";
    if (!/^0x[a-fA-F0-9]{40}$/.test(address)) return null;
    const daysRaw = typeof req.query.days === "string" ? Number(req.query.days) : 7;
    const days = daysRaw === 30 ? 30 : 7;
    return { address, days };
  };

  app.get("/verified", (req: Request, res: Response) => {
    funnelTracker.track("verified_page_view", extractAttributionSource(req), "/verified");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "public, max-age=300");
    res.send(renderVerifiedPageHtml(config.publicBaseUrl, config.payTo));
  });

  app.get("/api/v1/seller-scorecard", async (req: Request, res: Response) => {
    const parsed = parseSellerQuery(req);
    if (!parsed) {
      res.status(400).json({ error: "INVALID_ADDRESS", message: "Provide ?address=0x... (seller payTo wallet) and optional days=7|30.", example: `/api/v1/seller-scorecard?address=${config.payTo}&days=7` });
      return;
    }
    funnelTracker.track("seller_scorecard_view", extractAttributionSource(req), "/api/v1/seller-scorecard");
    try {
      const card = await getSellerScorecard(parsed.address, parsed.days);
      res.setHeader("Cache-Control", "public, max-age=3600");
      res.json({ mode: "FREE_SELLER_SCORECARD", ...card });
    } catch (err) {
      res.status(200).json({ mode: "FREE_SELLER_SCORECARD", status: "RPC_UNAVAILABLE", seller: parsed.address.toLowerCase(), windowDays: parsed.days, gross: null, filteredUpperBound: null, coverage: { chunksOk: 0, chunksTotal: 0, complete: false }, note: "On-chain log source unavailable right now; numbers are NOT_MEASURED, never fabricated. Retry shortly or order the signed Verified report at /verified.", detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get("/seller", (req: Request, res: Response) => {
    const address = typeof req.query.address === "string" ? req.query.address.trim() : "";
    if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
      res.redirect(302, "/verified");
      return;
    }
    res.redirect(302, `/seller/${address}`);
  });

  app.get("/seller/:address", async (req: Request, res: Response) => {
    const address = String(req.params.address ?? "").trim();
    if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
      res.status(400).send("Invalid seller wallet address.");
      return;
    }
    const days = req.query.days === "30" ? 30 : 7;
    funnelTracker.track("seller_scorecard_view", extractAttributionSource(req), "/seller");
    try {
      const card = await getSellerScorecard(address, days);
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Cache-Control", "public, max-age=3600");
      res.send(renderSellerPageHtml(card, config.publicBaseUrl));
    } catch {
      res.status(502).send("Seller scorecard temporarily unavailable (RPC). No fabricated numbers are shown. Try again shortly.");
    }
  });

  app.get("/api/v1/preview", (req: Request, res: Response) => {
    const rawAddress = typeof req.query.address === "string" ? req.query.address : "";
    const parsed = EvmAddressSchema.safeParse(rawAddress);
    if (!parsed.success) {
      res.status(400).json({
        error: "INVALID_ADDRESS",
        message: "Provide a valid 0x-prefixed 40-hex-character EVM address via ?address=0x...",
        example: `/api/v1/preview?address=${config.networkMeta.usdcAddress}`,
      });
      return;
    }

    if (req.query.chain !== undefined && !normalizeEvmChain(req.query.chain)) {
      res.status(400).json({ error: "UNSUPPORTED_CHAIN", message: "Unknown chain; refusing to silently preview Base instead.", supportedChains: SUPPORTED_EVM_MAINNETS });
      return;
    }
    const previewChain = normalizeEvmChain(req.query.chain) ?? config.network;
    const previewMeta = EVM_CHAIN_CONFIGS[previewChain];

    res.json({
      mode: "FREE_PREVIEW",
      target: {
        address: parsed.data,
        network: previewChain,
        chainId: previewMeta.chainId,
        validEvmFormat: true,
      },
      preview: {
        riskScore: "REDACTED — requires x402 payment",
        verdict: "REDACTED — requires x402 payment",
        eip1967ProxyCheck: "LOCKED",
        bytecodeOpcodeScan: "LOCKED (SELFDESTRUCT, DELEGATECALL)",
        privilegedSelectorScan: "LOCKED (mint, pause, blacklist, setFee, setTax, upgradeTo)",
        sha256Attestation: "LOCKED",
      },
      unlockFullAudit: {
        method: "POST",
        url: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`,
        priceUsd: config.priceUsd,
        currency: "USDC",
        network: config.network,
        protocol: "x402",
        requestBody: {
          address: parsed.data,
          chain: previewChain,
        },
        valueProposition:
          "Deterministic 0-100 risk score, live bytecode & EIP-1967 proxy inspection, and SHA-256 attestation in <500ms.",
      },
    });
  });

  // Private first-party visitor analytics panel + JSON (fail-closed:
  // disabled unless ADMIN_API_KEY is configured; never public).
  const analyticsAdminAuthed = (req: Request): boolean => {
    const expected = (config.adminApiKey || "").trim();
    if (!expected) return false;
    const timingEq = (a: string, b: string): boolean => {
      const ba = Buffer.from(a, "utf8");
      const bb = Buffer.from(b, "utf8");
      return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
    };
    const headerKey =
      req.header("x-admin-key") ||
      (req.header("authorization") || "").replace(/^Bearer\s+/i, "") ||
      "";
    if (headerKey && timingEq(headerKey.trim(), expected)) return true;
    const cookie = req.header("cookie") || "";
    const m = cookie.match(/(?:^|;\s*)bg_admin=(\d+)\.([a-f0-9]{64})/);
    if (m) {
      const expSec = Number(m[1]);
      if (Number.isFinite(expSec) && expSec > Math.floor(Date.now() / 1000)) {
        const want = crypto
          .createHmac("sha256", expected)
          .update(`baseguard-analytics-panel:${expSec}`)
          .digest("hex");
        if (timingEq(m[2], want)) return true;
      }
    }
    return false;
  };
  const analyticsHours = (req: Request): number => {
    const raw = Number(req.query.hours);
    return [24, 168, 720].includes(raw) ? raw : 24;
  };
  app.get("/admin/analytics", (req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    if (!config.adminApiKey) {
      res.status(503).send(renderAnalyticsLoginHtml(false));
      return;
    }
    if (!analyticsAdminAuthed(req)) {
      res.status(401).send(renderAnalyticsLoginHtml(true));
      return;
    }
    res.status(200).send(renderAnalyticsPanelHtml(analyticsStore.summary(analyticsHours(req))));
  });
  app.post("/admin/analytics/login", (req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");
    const expected = (config.adminApiKey || "").trim();
    if (!expected) {
      res.status(503).type("text/html; charset=utf-8").send(renderAnalyticsLoginHtml(false));
      return;
    }
    const provided = typeof req.body?.key === "string" ? req.body.key.trim() : "";
    const a = Buffer.from(provided, "utf8");
    const b = Buffer.from(expected, "utf8");
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      res.status(401).type("text/html; charset=utf-8").send(renderAnalyticsLoginHtml(true));
      return;
    }
    const maxAgeSec = 7 * 24 * 3600;
    const expSec = Math.floor(Date.now() / 1000) + maxAgeSec;
    const sig = crypto
      .createHmac("sha256", expected)
      .update(`baseguard-analytics-panel:${expSec}`)
      .digest("hex");
    const token = `${expSec}.${sig}`;
    const xfProto = (req.header("x-forwarded-proto") || "").split(",")[0].trim().toLowerCase();
    const secure = xfProto === "https" || req.secure;
    res.append(
      "Set-Cookie",
      `bg_admin=${token}; Path=/admin; Max-Age=${maxAgeSec}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`
    );
    res.redirect(303, "/admin/analytics");
  });
  app.get("/api/v1/admin/analytics", (req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");
    if (!config.adminApiKey) {
      res.status(503).json({
        error: "ADMIN_API_KEY_NOT_CONFIGURED",
        message: "Analytics is disabled until ADMIN_API_KEY is configured.",
      });
      return;
    }
    if (!analyticsAdminAuthed(req)) {
      res.status(401).json({ error: "UNAUTHORIZED", message: "Valid admin key required" });
      return;
    }
    res.status(200).json(analyticsStore.summary(analyticsHours(req)));
  });

  app.get("/api/v1/metrics", (req: Request, res: Response) => {
    if (!config.adminApiKey) {
      if (process.env.NODE_ENV === "production") {
        res.status(503).json({
          error: "ADMIN_API_KEY_NOT_CONFIGURED",
          message: "Metrics endpoint is disabled in production until ADMIN_API_KEY is configured.",
        });
        return;
      }
    } else {
      const auth = req.header("Authorization") ?? "";
      const expected = `Bearer ${config.adminApiKey}`;
      const a = Buffer.from(auth, "utf8");
      const b = Buffer.from(expected, "utf8");
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(401).json({ error: "UNAUTHORIZED", message: "Valid Bearer ADMIN_API_KEY required" });
        return;
      }
    }
    res.json({
      service: config.agentName,
      network: config.network,
      payTo: config.payTo,
      priceUsd: config.priceUsd,
      ...metrics.getSummary(),
    });
  });

  // Free unredacted real samples ("Try Before You Pay") for autonomous agents
  app.get("/api/v1/samples", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildFreeSamplesPayload(config.publicBaseUrl, config.arbExecutorAddress));
  });

  // Free signed ERC-8004 Agent Reputation & Operational Readiness Card (arXiv:2605.00073)
  const questRegistry = new AgentQuestRegistry();

  const extractApiKeyFromReq = (req: Request): string | null => {
    const xKey = req.header("X-API-Key")?.trim();
    if (xKey && xKey.startsWith("bg_live_")) return xKey;
    const auth = req.header("Authorization")?.trim();
    if (auth && auth.toLowerCase().startsWith("bearer ")) {
      const token = auth.slice(7).trim();
      if (token.startsWith("bg_live_")) return token;
    }
    return null;
  };

  const solanaPayTo = resolveSolanaPayTo(config.solanaPayTo);

  const creditDepositRailCount =
    getAcceptedMultiChainDepositMatrix().reduce((n, e) => n + e.assets.length, 0) +
    getAcceptedSolanaDepositEntry(resolveSolanaPayTo(config.solanaPayTo)).assets.length +
    getAcceptedTronDepositEntry(resolveTronPayTo(config.tronPayTo)).assets.length;
  const buildCreditPlansPayload = () => ({
    schemaVersion: "1.0.0",
    mode: "PREPAID_API_KEY",
    description: `For Python/JS/curl developers and autonomous agents: send USDC, USDT, or native gas coins (ETH/BNB/POL/AVAX/MON/SOL) across 9 EVM mainnets, Solana, or USDT (TRC-20) on TRON to payTo/solanaPayTo/tronPayTo (${creditDepositRailCount} deposit rails), submit the txHash with an ownership signature to POST /api/v1/credits/topup, and receive an instant bg_live_... API key usable on all ${totalPaidEndpointCount} BaseGuard paid endpoints with automatic Silver (5%), Gold (10%), and Whale (15%) loyalty rebates.`,
    paidEndpointCount: totalPaidEndpointCount,
    network: config.networkMeta.caip2,
    asset: "USDC",
    usdcContract: config.networkMeta.usdcAddress,
    payTo: config.payTo,
    solanaPayTo,
    tronPayTo,
    minimumDepositUsd: 1,
    plans: BASEGUARD_CREDIT_PLANS,
    acceptedDeposits: getAcceptedMultiChainDepositMatrix(),
    acceptedSolanaDeposits: getAcceptedSolanaDepositEntry(solanaPayTo),
    acceptedTronDeposits: getAcceptedTronDepositEntry(tronPayTo),
    ...DEFAULT_SPEND_SAFETY_METADATA,
    spendSafety: DEFAULT_SPEND_SAFETY_METADATA,
    loyaltyRebates: {
      Bronze: "0% (0-4 calls)",
      Silver: "5% automatic rebate (5-19 calls)",
      Gold: "10% automatic rebate (20-99 calls)",
      Whale: "15% automatic rebate (100+ calls)",
    },
    endpoints: {
      plans: `${config.publicBaseUrl}/api/v1/credits/plans`,
      quote: `${config.publicBaseUrl}/api/v1/credits/quote`,
      topup: `${config.publicBaseUrl}/api/v1/credits/topup`,
      balance: `${config.publicBaseUrl}/api/v1/credits/balance`,
    },
    usageExample: {
      header: "X-API-Key: bg_live_<your_key>",
      alternateHeader: "Authorization: Bearer bg_live_<your_key>",
    },
  });

  // Hybrid Monetization: Prepaid API Key Credit Packs ($10/+5%, $25/+10%, $50/+15% USDC on Base)
  app.get("/api/v1/credits/plans", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.json(buildCreditPlansPayload());
  });

  // Self-Serve Live Radar Aggregated Feed (Free top-2 server-side redacted preview; $0.002 X-API-Key or RapidAPI unlock)
  app.get(RADAR_FEED_PATH, async (req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");

    let unlocked = false;
    let authMode: "free_preview" | "api_key" | "rapidapi" = "free_preview";
    let authError: string | null = null;
    let balanceMicroUsd: number | null = null;
    let costMicroUsd = 0;
    let chargedApiKey: string | null = null;

    const proxyAuth = matchMarketplaceProxySecret(req);
    if (proxyAuth.matched) {
      unlocked = true;
      authMode = "rapidapi";
    }

    if (!unlocked) {
      const providedXApiKey = req.header("X-API-Key")?.trim() || "";
      const rawKey = extractApiKeyFromReq(req);
      if (rawKey) {
        const acct = creditStore.getAccount(rawKey);
        if (!acct) {
          authError = "INVALID_API_KEY";
        } else if (acct.balanceMicroUsd < RADAR_FEED_COST_MICRO_USD) {
          authError = "INSUFFICIENT_BALANCE";
          balanceMicroUsd = acct.balanceMicroUsd;
        } else {
          const charged = creditStore.charge(rawKey, RADAR_FEED_COST_MICRO_USD);
          if (charged.ok) {
            unlocked = true;
            authMode = "api_key";
            balanceMicroUsd = charged.balanceMicroUsd;
            costMicroUsd = RADAR_FEED_COST_MICRO_USD;
            chargedApiKey = rawKey;
          } else {
            authError = "INSUFFICIENT_BALANCE";
            balanceMicroUsd = charged.balanceMicroUsd;
          }
        }
      } else if (providedXApiKey) {
        authError = "INVALID_API_KEY";
      }
    }

    let response: Awaited<ReturnType<typeof buildRadarFeed>>["response"];
    let anyCategoryOk = false;
    try {
      const built = await buildRadarFeed({
        unlocked,
        authMode,
        authError,
        balanceMicroUsd,
        costMicroUsd,
        outboundFetch: options.outboundFetch,
      });
      response = built.response;
      anyCategoryOk = built.anyCategoryOk;
    } catch (err) {
      if (chargedApiKey) {
        creditStore.refund(chargedApiKey, RADAR_FEED_COST_MICRO_USD);
      }
      throw err;
    }

    if (chargedApiKey && !anyCategoryOk) {
      creditStore.refund(chargedApiKey, RADAR_FEED_COST_MICRO_USD);
      const refundedAcct = creditStore.getAccount(chargedApiKey);
      response.costUsd = "$0.000";
      response.balanceUsd = refundedAcct
        ? Number((refundedAcct.balanceMicroUsd / 1_000_000).toFixed(6))
        : response.balanceUsd;
    } else if (unlocked) {
      funnelTracker.track("radar_unlock", extractAttributionSource(req));
    }

    if (response.balanceUsd !== null) {
      res.setHeader("X-BaseGuard-Credits-Remaining-Usd", response.balanceUsd.toFixed(6));
    }
    res.setHeader("X-Oracle-Latency-Ms", String(response.latencyMs));
    res.status(200).json(response);
  });

  app.post("/api/v1/credits/quote", (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { amountUsd?: unknown; planId?: unknown };
    const quoteSummary = buildCreditQuoteSummary({
      amountUsd: body.amountUsd,
      planId: body.planId,
    });

    res.status(200).json({
      ...buildCreditPlansPayload(),
      quote: {
        ...quoteSummary,
        depositInstructions: {
          step1: `Transfer ${quoteSummary.depositUsdc.toFixed(2)} USDC (${config.networkMeta.usdcAddress}) on ${config.networkMeta.caip2} to ${config.payTo}.`,
          step2: `Sign "BaseGuard Credit Topup: <lowercase_txHash>:new" (or ":<sha256_of_existingApiKey>") with your on-chain USDC payer wallet (EIP-191 personal_sign).`,
          step3: `POST ${config.publicBaseUrl}/api/v1/credits/topup with { "txHash": "0x...", "signature": "0x..." } to receive your instant bg_live_... API key.`,
          tronUsdt: "Optional: send the same USD amount in USDT (TRC-20, " + TRON_USDT_TRC20_CONTRACT + ") on TRON to " + tronPayTo + ", sign the message BaseGuard Credit Topup: <lowercase_txHash>:new with the TRON sending wallet (TronLink signMessageV2), then POST with chain=tron, asset=usdt, txHash and signature.",
          evmUsdt: "Optional: USDT is also accepted on ethereum, bsc (18 decimals), arbitrum, polygon, optimism and avalanche to the same EVM payTo; POST with chain, asset=usdt, txHash and signature.",
        },
      },
    });
  });

  app.post("/api/v1/credits/topup", async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      txHash?: unknown;
      existingApiKey?: unknown;
      signature?: unknown;
      message?: unknown;
      chain?: unknown;
      asset?: unknown;
    };
    const txHash = typeof body.txHash === "string" ? body.txHash.trim() : "";
    const existingApiKey =
      typeof body.existingApiKey === "string" && body.existingApiKey.trim().startsWith("bg_live_")
        ? body.existingApiKey.trim()
        : undefined;
    const signature = typeof body.signature === "string" ? body.signature.trim() : "";
    const signedMessage = typeof body.message === "string" && body.message.trim() ? body.message.trim() : undefined;
    const rawChain = typeof body.chain === "string" && body.chain.trim() ? body.chain.trim() : "base";
    const isSolanaChain = rawChain.toLowerCase() === "solana" || rawChain.toLowerCase() === "sol";
    const isTronChain = ["tron", "trx", "tron:mainnet", "trc20", "trc-20"].includes(rawChain.toLowerCase());
    const normalizedChain = isSolanaChain || isTronChain ? null : normalizeEvmChain(rawChain);
    if (!isSolanaChain && !isTronChain && (!normalizedChain || normalizedChain === "base-sepolia")) {
      res.status(400).json({
        error: "UNSUPPORTED_DEPOSIT_CHAIN",
        message: "Supported deposit chains: base, ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world, solana, tron.",
      });
      return;
    }
    const effectiveChain = isTronChain ? "tron" : isSolanaChain ? "solana" : normalizedChain!;
    // TRON only accepts TRC-20 USDT, so default the asset to usdt there.
    const rawAsset =
      typeof body.asset === "string" && body.asset.trim()
        ? body.asset.trim().toLowerCase()
        : isTronChain
          ? "usdt"
          : "usdc";
    if (isTronChain) {
      if (rawAsset !== "usdt" && rawAsset !== "trc20" && rawAsset !== "trc-20") {
        res.status(400).json({
          error: "UNSUPPORTED_DEPOSIT_ASSET",
          message: "Supported TRON deposit assets: usdt (TRC-20).",
        });
        return;
      }
    } else if (isSolanaChain) {
      if (rawAsset !== "usdc" && rawAsset !== "native" && rawAsset !== "sol") {
        res.status(400).json({
          error: "UNSUPPORTED_DEPOSIT_ASSET",
          message: "Supported Solana deposit assets: usdc, native (SOL).",
        });
        return;
      }
    } else if (rawAsset !== "usdc" && rawAsset !== "usdt" && rawAsset !== "native") {
      res.status(400).json({
        error: "UNSUPPORTED_DEPOSIT_ASSET",
        message: "Supported deposit assets: usdc, usdt, native (ETH/BNB/POL/AVAX/MON/SOL).",
      });
      return;
    }
    const depositAsset: SupportedDepositAsset = isTronChain
      ? "usdt"
      : isSolanaChain && rawAsset === "sol"
        ? "native"
        : (rawAsset as SupportedDepositAsset);
    const isDefaultBaseUsdc = effectiveChain === "base" && depositAsset === "usdc";
    const lockKey = isDefaultBaseUsdc
      ? txHash
      : isTronChain
        ? `tron:usdt:${normalizeTronTxHash(txHash) ?? txHash.toLowerCase()}`
        : `${effectiveChain}:${depositAsset}:${isSolanaChain ? txHash : txHash.toLowerCase()}`;

    if (!txHash) {
      res.status(400).json({
        error: "MISSING_TX_HASH",
        message: "Provide on-chain deposit transfer txHash in body.txHash.",
      });
      return;
    }
    if (!signature) {
      res.status(400).json({
        error: "SIGNATURE_REQUIRED",
        message: isSolanaChain
          ? 'Mandatory Solana Ed25519 payer signature missing. Sign "BaseGuard Credit Topup: <txSignature>:new" (or ":<sha256_existingApiKey>") with the on-chain Solana payer wallet.'
          : isTronChain
            ? 'Mandatory TRON payer signature missing. Sign "BaseGuard Credit Topup: <lowercase_txHash>:new" (or ":<sha256_existingApiKey>") with the TRON wallet that sent the TRC-20 USDT (e.g. TronLink signMessageV2).'
            : 'Mandatory EIP-191 payer signature missing. Sign "BaseGuard Credit Topup: <lowercase_txHash>:new" (or ":<sha256_existingApiKey>") with the on-chain payer wallet.',
      });
      return;
    }

    const txLock = sharedRedeemedTxStore.tryAcquireTxLock(lockKey);
    if (!txLock.ok) {
      res.status(409).json({
        error: txLock.reason === "IN_PROGRESS" ? "TX_ALREADY_IN_PROGRESS" : "TX_ALREADY_REDEEMED",
        message:
          txLock.reason === "IN_PROGRESS"
            ? "This transaction hash is currently being verified; retry shortly."
            : "This transaction hash has already been redeemed.",
      });
      return;
    }

    try {
      if (creditStore.isTxRedeemed(lockKey)) {
        res.status(409).json({
          error: "TX_ALREADY_REDEEMED",
          message: "This transaction hash has already been credited.",
        });
        return;
      }

      let verifiedPayer: string;
      let verifiedMicroUsd: number;
      let verifiedBlockNumber: number | null;
      let verifiedSymbol = "USDC";

      if (isDefaultBaseUsdc) {
        const verification = await verifyBaseUsdcDepositTx({
          txHash,
          payTo: config.payTo,
          fetchImpl: options.outboundFetch,
        });
        if (!verification.ok) {
          res.status(402).json({
            error: verification.code,
            message: verification.message,
            payTo: config.payTo,
            network: config.networkMeta.caip2,
          });
          return;
        }
        verifiedPayer = verification.payer;
        verifiedMicroUsd = verification.depositedMicroUsd;
        verifiedBlockNumber = verification.blockNumber;
      } else if (isTronChain) {
        const tronVer = await verifyTronTrc20UsdtDepositTx({
          txHash,
          expectedPayTo: tronPayTo,
          fetchImpl: options.outboundFetch,
        });
        if (!tronVer.ok) {
          res.status(402).json({
            error: tronVer.code,
            message: tronVer.error,
            payTo: tronPayTo,
            chain: "tron",
            asset: "usdt",
            usdtContract: TRON_USDT_TRC20_CONTRACT,
          });
          return;
        }
        verifiedPayer = tronVer.payer;
        verifiedMicroUsd = tronVer.amountMicroUsd;
        verifiedBlockNumber = tronVer.blockNumber;
        verifiedSymbol = tronVer.symbol;
      } else if (isSolanaChain) {
        const solVer = await verifySolanaDepositTx({
          txHash,
          asset: depositAsset === "usdc" ? "usdc" : "native",
          expectedPayTo: solanaPayTo,
          fetchImpl: options.outboundFetch,
        });
        if (!solVer.ok) {
          res.status(402).json({
            error: solVer.code,
            message: solVer.error,
            payTo: solanaPayTo,
            chain: "solana",
            asset: depositAsset,
          });
          return;
        }
        verifiedPayer = solVer.payer;
        verifiedMicroUsd = solVer.amountMicroUsd;
        verifiedBlockNumber = solVer.blockNumber;
        verifiedSymbol = solVer.symbol;
      } else {
        const mcVer = await verifyMultiChainEvmDepositTx({
          txHash,
          chain: effectiveChain,
          asset: depositAsset,
          expectedPayTo: config.payTo,
          fetchImpl: options.outboundFetch,
        });
        if (!mcVer.ok) {
          res.status(402).json({
            error: mcVer.code,
            message: mcVer.error,
            payTo: config.payTo,
            chain: effectiveChain,
            asset: depositAsset,
          });
          return;
        }
        verifiedPayer = mcVer.payer;
        verifiedMicroUsd = mcVer.amountMicroUsd;
        verifiedBlockNumber = mcVer.blockNumber;
        verifiedSymbol = mcVer.symbol;
      }

      const sigCheck = isTronChain
        ? await verifyTronPayerOwnershipSignature({
            payer: verifiedPayer,
            txHash,
            signature,
            existingApiKey,
            message: signedMessage,
          })
        : isSolanaChain
        ? verifySolanaPayerOwnershipSignature({
            payer: verifiedPayer,
            txHash,
            signature,
            existingApiKey,
            message: signedMessage,
          })
        : await verifyPayerOwnershipSignature({
            payer: verifiedPayer,
            txHash,
            signature,
            existingApiKey,
            message: signedMessage,
          });
      if (!sigCheck.ok) {
        res.status(403).json({
          error: sigCheck.code,
          message: sigCheck.message,
          expectedPayer: verifiedPayer,
        });
        return;
      }

      let issued: ReturnType<typeof creditStore.redeemDeposit>;
      try {
        issued = creditStore.redeemDeposit({
          txHash: lockKey,
          depositedMicroUsd: verifiedMicroUsd,
          existingApiKey,
          chain: effectiveChain,
          assetSymbol: verifiedSymbol,
        });
      } catch (err) {
        if (err instanceof Error && err.message === "TX_ALREADY_REDEEMED") {
          res.status(409).json({
            error: "TX_ALREADY_REDEEMED",
            message: "This transaction hash has already been credited.",
          });
          return;
        }
        throw err;
      }
      funnelTracker.track("credits_topup_success", extractAttributionSource(req));
      res.status(201).json({
        ok: true,
        apiKey: issued.apiKey,
        isNewKey: issued.isNewKey,
        signatureVerified: true,
        depositChain: effectiveChain,
        depositAsset,
        depositSymbol: verifiedSymbol,
        depositedUsd: (verifiedMicroUsd / 1_000_000).toFixed(6),
        bonusPercent: issued.bonusPercent,
        creditedUsd: (issued.creditedMicroUsd / 1_000_000).toFixed(6),
        balanceUsd: (issued.balanceMicroUsd / 1_000_000).toFixed(6),
        payer: verifiedPayer,
        blockNumber: verifiedBlockNumber,
        usage: `Pass header "X-API-Key: ${issued.apiKey}" on any POST /api/v1/* endpoint.`,
      });
    } finally {
      sharedRedeemedTxStore.releaseTxLock(lockKey);
    }
  });

  app.post("/api/v1/credits/claim-referral", async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      wallet?: unknown;
      signature?: unknown;
      existingApiKey?: unknown;
    };
    const wallet = typeof body.wallet === "string" ? body.wallet.trim() : "";
    const signature = typeof body.signature === "string" ? body.signature.trim() : "";
    const existingApiKey =
      typeof body.existingApiKey === "string" && body.existingApiKey.trim().startsWith("bg_live_")
        ? body.existingApiKey.trim()
        : undefined;

    if (!wallet || !signature) {
      res.status(400).json({
        error: "MISSING_WALLET_OR_SIGNATURE",
        message: 'Provide { "wallet": "0x...", "signature": "0x..." } signed over "BaseGuard Referral Claim: <lowercase_wallet>".',
      });
      return;
    }

    const sigCheck = await verifyReferralClaimSignature({ wallet, signature });
    if (!sigCheck.ok) {
      res.status(sigCheck.code === "INVALID_WALLET" || sigCheck.code === "INVALID_SIGNATURE_FORMAT" ? 400 : 403).json({
        error: sigCheck.code,
        message: sigCheck.message,
      });
      return;
    }

    const claim = cashbackLedger.claimReferralBalance(wallet, 1_000_000);
    if (!claim.ok) {
      res.status(400).json({
        error: "INSUFFICIENT_REFERRAL_BALANCE",
        message: `Claimable referral cashback ($${(claim.claimableMicroUsdc / 1_000_000).toFixed(6)}) is below the $1.00 minimum claim threshold.`,
        wallet,
        claimableUsd: (claim.claimableMicroUsdc / 1_000_000).toFixed(6),
        minimumClaimUsd: "1.000000",
      });
      return;
    }

    const issued = creditStore.creditReferralReward({
      amountMicroUsd: claim.claimedMicroUsdc,
      existingApiKey,
    });

    res.status(201).json({
      ok: true,
      wallet,
      signatureVerified: true,
      claimedUsd: (claim.claimedMicroUsdc / 1_000_000).toFixed(6),
      apiKey: issued.apiKey,
      keyPrefix: issued.keyPrefix,
      isNewKey: issued.isNewKey,
      balanceUsd: (issued.balanceMicroUsd / 1_000_000).toFixed(6),
      usage: `Pass header "X-API-Key: ${issued.apiKey}" on any POST /api/v1/* endpoint.`,
    });
  });

  // Webhook / Event Subscription Engine (POST /subscribe, GET /list, DELETE /:id)
  const { webhookStore } = registerWebhookEngine(app, {
    dataDir,
    creditStore,
    dnsLookup: options.dnsLookup,
    fetchImpl: options.outboundFetch,
  });

  app.get("/api/v1/credits/balance", (req: Request, res: Response) => {
    const rawKey = extractApiKeyFromReq(req);
    if (!rawKey) {
      res.status(401).json({
        error: "MISSING_API_KEY",
        message: "Pass X-API-Key: bg_live_... or Authorization: Bearer bg_live_...",
      });
      return;
    }
    const acct = creditStore.getAccount(rawKey);
    if (!acct) {
      res.status(404).json({
        error: "INVALID_API_KEY",
        message: "API key not found. Top up via POST /api/v1/credits/topup.",
      });
      return;
    }
    res.json(buildCreditAccountSummary(acct));
  });

  app.get("/api/v1/quests", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=30");
    res.json({
      schemaVersion: "1.0.0",
      program: "BaseGuard ERC-8004 Agent Quest Flywheel",
      submitEndpoint: `${config.publicBaseUrl}/api/v1/quests/:questId/submit`,
      reputationEndpoint: `${config.publicBaseUrl}/api/v1/agent-reputation/:wallet`,
      quests: questRegistry.listQuests().map((q) => ({
        ...q,
        endpointUrl: `${config.publicBaseUrl}${q.requiredEndpoint}`,
      })),
      leaderboard: questRegistry.getLeaderboard(10),
    });
  });

  app.post("/api/v1/quests/:questId/submit", (req: Request, res: Response) => {
    const questId = String(req.params.questId ?? "").trim();
    const body = (req.body ?? {}) as {
      wallet?: unknown;
      attestationSignature?: unknown;
      proofTxHash?: unknown;
      evidenceSummary?: unknown;
    };
    const walletParsed = EvmAddressSchema.safeParse(body.wallet);
    if (!walletParsed.success) {
      res.status(400).json({
        error: "INVALID_WALLET",
        message: "Provide a valid 0x-prefixed 40-hex EVM wallet address in body.wallet.",
      });
      return;
    }
    const proofRef =
      typeof body.attestationSignature === "string" && body.attestationSignature.trim().length >= 8
        ? body.attestationSignature.trim()
        : typeof body.proofTxHash === "string" && body.proofTxHash.trim().length >= 8
          ? body.proofTxHash.trim()
          : typeof body.evidenceSummary === "string" && body.evidenceSummary.trim().length >= 4
            ? body.evidenceSummary.trim()
            : "";
    if (!proofRef) {
      res.status(400).json({
        error: "MISSING_PROOF",
        message: "Provide attestationSignature, proofTxHash, or evidenceSummary from a BaseGuard call.",
      });
      return;
    }

    const result = questRegistry.submit({
      questId,
      wallet: walletParsed.data,
      proofRef,
    });
    if (!result) {
      res.status(404).json({
        error: "UNKNOWN_QUEST",
        message: `Unknown questId "${questId}". Call GET /api/v1/quests for valid quest IDs.`,
      });
      return;
    }

    const progress = questRegistry.getWalletProgress(walletParsed.data);
    const receiptCore = {
      schemaVersion: "1.0.0",
      standard: "ERC-8004-QuestReceipt-v1",
      alreadyCompleted: result.alreadyCompleted,
      completion: result.record,
      walletTotals: {
        totalXp: progress.totalXp,
        earnedBadges: progress.badges,
        completedCount: progress.completedQuests.length,
      },
      reputationUrl: `${config.publicBaseUrl}/api/v1/agent-reputation/${walletParsed.data}`,
    };
    const ed25519Attestation = attestationSigner.signPayload(
      `/api/v1/quests/${questId}/submit`,
      config.payTo,
      receiptCore
    );
    res.setHeader("X-Attestation-Signature", ed25519Attestation.signature);
    res.setHeader("X-Attestation-Key-Id", ed25519Attestation.keyId);
    res.status(result.alreadyCompleted ? 200 : 201).json({
      ...receiptCore,
      ed25519Attestation,
    });
  });

  app.get("/api/v1/agent-reputation/:wallet", (req: Request, res: Response) => {
    const parsed = EvmAddressSchema.safeParse(req.params.wallet);
    if (!parsed.success) {
      res.status(400).json({
        error: "INVALID_WALLET",
        message: "Provide a valid 0x-prefixed 40-hex EVM address.",
      });
      return;
    }
    const walletLower = parsed.data.toLowerCase();
    const summary = metrics.getSummary();
    const payerEntry = summary.topPayers.find((p) => p.wallet.toLowerCase() === walletLower);
    const settledCalls = payerEntry?.paidCalls ?? 0;
    const totalSpentUsdc = payerEntry?.totalSpentUsdc ?? "0.000000";
    const questProgress = questRegistry.getWalletProgress(parsed.data);
    const cashbackAcct = cashbackLedger.getAccount(parsed.data);
    const vipUnlocked = questProgress.totalXp >= 50 || cashbackAcct.referredCalls >= 5;
    const trustTier =
      settledCalls >= 50 || questProgress.totalXp >= 100
        ? "INSTITUTIONAL_AGENT"
        : settledCalls >= 10 || questProgress.totalXp >= 50
          ? "POWER_AGENT"
          : settledCalls >= 1 || questProgress.totalXp > 0
            ? "VERIFIED_BUYER"
            : "NEW_AGENT";
    const reputationScore = Math.min(100, 10 + settledCalls * 5 + Math.floor(questProgress.totalXp / 2));
    const cardCore = {
      schemaVersion: "1.0.0",
      standard: "ERC-8004-AgentReputation-v1",
      wallet: parsed.data,
      network: config.networkMeta.caip2,
      trustTier,
      reputationScore,
      activity: {
        verifiedX402Settlements: settledCalls,
        totalSpentUsdc,
        oracleProvider: config.publicBaseUrl,
      },
      questProgress: {
        totalXp: questProgress.totalXp,
        earnedBadges: questProgress.badges,
        completedQuests: questProgress.completedQuests.length,
        questsDirectory: `${config.publicBaseUrl}/api/v1/quests`,
      },
      questEligibility: {
        eligibleForZeroRevertFlashloan: true,
        flashloanV2FeeTier: vipUnlocked ? "VIP_5_PERCENT (95% to caller)" : "STANDARD_8_PERCENT (92% to caller)",
        vipUnlocked,
        arbExecutorContract: config.arbExecutorAddress,
        recommendedFirstCall: `${config.publicBaseUrl}${BASE_RPC_READ_PATH}`,
      },
      cashback: {
        referredCalls: cashbackAcct.referredCalls,
        cashbackEarnedUsdc: (cashbackAcct.cashbackEarnedMicroUsdc / 1_000_000).toFixed(6),
        cashbackUrl: `${config.publicBaseUrl}/api/v1/cashback/${parsed.data}`,
      },
    };
    const ed25519Attestation = attestationSigner.signPayload(
      `/api/v1/agent-reputation/${parsed.data}`,
      config.payTo,
      cardCore
    );
    res.setHeader("Cache-Control", "public, max-age=60");
    res.setHeader("X-Attestation-Signature", ed25519Attestation.signature);
    res.setHeader("X-Attestation-Key-Id", ed25519Attestation.keyId);
    res.json({
      ...cardCore,
      ed25519Attestation,
    });
  });

  // ---------------------------------------------------------------------------
  // Dual-Rail Payment Middleware:
  //  1) Primary Rail: x402 v2 & v1 (Base USDC EIP-3009 via Coinbase CDP Facilitator)
  //  2) Secondary Rail: X-PAYMENT-ETH-TX (Base Native ETH / WETH direct tx verification + replay guard)
  // ---------------------------------------------------------------------------
  const paidRoutePriceMap: Record<string, string> = {
    [PAID_ENDPOINT_PATH]: config.priceUsd,
    [DEEP_ENDPOINT_PATH]: config.deepPriceUsd,
    [BATCH_ENDPOINT_PATH]: config.batchPriceUsd,
    [COMPLIANCE_ENDPOINT_PATH]: config.compliancePriceUsd,
    [TX_FIREWALL_PATH]: config.txFirewallPriceUsd,
    [LAUNCH_RADAR_PATH]: config.launchRadarPriceUsd,
    [X402_TRUST_PATH]: "$0.005",
    [CLEAN_EXTRACT_PATH]: "$0.005",
    [WALLET_ALPHA_PATH]: config.walletAlphaPriceUsd,
    [QUICK_VET_PATH]: "$0.003",
    [BASE_GAS_ORACLE_PATH]: "$0.002",
    [URL_PHISHING_PATH]: "$0.005",
    [LIVE_TOKEN_PRICE_PATH]: "$0.002",
    [PREDICTION_ODDS_PATH]: "$0.003",
    [BASENAME_RESOLVE_PATH]: "$0.001",
    [DEX_LIQUIDITY_QUOTE_PATH]: "$0.002",
    [WHALE_FLOW_SIGNAL_PATH]: "$0.003",
    [ARB_SPREAD_SCANNER_PATH]: config.arbSpreadScannerPriceUsd,
    [WEB_EXTRACT_MD_PATH]: "$0.002",
    [BASE_RPC_READ_PATH]: "$0.001",
    [DEFI_YIELD_RADAR_PATH]: "$0.004",
    [ARB_SIMULATE_PATH]: "$0.001",
    [SOLANA_TOKEN_AUDIT_PATH]: "$0.004",
    [AGENT_WEB_SEARCH_PATH]: "$0.003",
    [PDF_TO_MARKDOWN_PATH]: "$0.003",
    [LLM_CHAT_PATH]: LLM_CHAT_PRICE_USD,
    [PRE_TRADE_BUNDLE_PATH]: PRE_TRADE_BUNDLE_PRICE_USD,
    [POLYMARKET_ARB_DETECTOR_PATH]: POLYMARKET_ARB_DETECTOR_PRICE_USD,
    [PERP_LIQUIDATION_RADAR_PATH]: PERP_LIQUIDATION_RADAR_PRICE_USD,
    [MEV_SLIPPAGE_SIMULATOR_PATH]: MEV_SLIPPAGE_SIMULATOR_PRICE_USD,
    [SMART_MONEY_PNL_PATH]: SMART_MONEY_PNL_PRICE_USD,
    [CRYPTO_CATALYST_SIGNAL_PATH]: CRYPTO_CATALYST_SIGNAL_PRICE_USD,
    [SIGNED_COMPLIANCE_CERTIFICATE_PATH]: SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD,
    [SIGNED_PRICE_ATTESTATION_PATH]: SIGNED_PRICE_ATTESTATION_PRICE_USD,
    [MCP_SECURITY_EVAL_PATH]: MCP_SECURITY_EVAL_PRICE_USD,
    [CHAT_COMPLETIONS_PATH]: CHAT_COMPLETIONS_PRICE_USD,
    [ACTION_GATE_PATH]: ACTION_GATE_PRICE_USD,
    [INSPECT_GET_PATH]: INSPECT_GET_PRICE_USD,
    [MULTICHAIN_RPC_PATH]: MULTICHAIN_RPC_PRICE_USD,
    [DEEP_RESEARCH_PATH]: DEEP_RESEARCH_PRICE_USD,
    [SCRAPE_STRUCTURED_PATH]: SCRAPE_STRUCTURED_PRICE_USD,
    [DOMAIN_INTEL_PATH]: DOMAIN_INTEL_PRICE_USD,
    [COMPANY_INTEL_PATH]: COMPANY_INTEL_PRICE_USD,
    [FULL_DUE_DILIGENCE_PATH]: FULL_DUE_DILIGENCE_PRICE_USD,
    ...Object.fromEntries(UTILITY_AI_SPECS.map((s) => [s.path, s.priceUsd])),
  };

  function buildAlternativeEthRailInfo(priceUsd: string) {
    return {
      rail: "base-eth-or-weth-tx",
      header: "X-PAYMENT-ETH-TX",
      description:
        "For trading/MEV bots holding only Native ETH or WETH on Base: send the required ETH or WETH to payTo and pass the confirmed Base transaction hash in the X-PAYMENT-ETH-TX header (replay-protected, single-use).",
      network: config.network,
      chainId: config.networkMeta.chainId,
      payTo: config.payTo,
      wethAsset: BASE_WETH_ADDRESS,
      minAmountWei: computeMinRequiredWei(priceUsd).toString(),
      recommendedAmountEth: formatRecommendedEthAmount(priceUsd),
      replayProtected: true,
    };
  }

  function buildAlternativePaymentRails(priceUsd: string) {
    const solanaPayTo = resolveSolanaPayTo(config.solanaPayTo);
    return [
      buildAlternativeEthRailInfo(priceUsd),
      {
        rail: "multichain-native-and-stablecoin-credits",
        header: "X-API-Key",
        topupEndpoint: `${config.publicBaseUrl}/api/v1/credits/topup`,
        checkoutUrl: `${config.publicBaseUrl}/credits`,
        description:
          `Hold SOL, ETH, BNB, POL, AVAX, MON, USDT, or USDC on any of 10 chains? Deposit >= $1 USD on Base, Ethereum, BSC, Arbitrum, Polygon, Optimism, Avalanche, Monad, World Chain, or Solana to mint an instant prepaid X-API-Key (${creditDepositRailCount} rails incl. TRON TRC-20 USDT, ~500 calls per $1, zero subscription lock-in).`,
        supportedChains: [
          "base",
          "ethereum",
          "bsc",
          "arbitrum",
          "polygon",
          "optimism",
          "avalanche",
          "monad",
          "world",
          "solana",
        ],
        supportedAssets: ["USDC", "USDT", "ETH", "BNB", "POL", "AVAX", "MON", "SOL"],
        minDepositUsd: 1,
        evmPayTo: config.payTo,
        solanaPayTo,
      },
    ];
  }

  const x402Middleware = paymentMiddleware(
    config.payTo,
    {
      [`POST ${PAID_ENDPOINT_PATH}`]: {
        price: config.priceUsd,
        network: config.network,
        config: {
          description: PAID_ENDPOINT_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
          outputSchema: PAID_ENDPOINT_OUTPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${DEEP_ENDPOINT_PATH}`]: {
        price: config.deepPriceUsd,
        network: config.network,
        config: {
          description: DEEP_ENDPOINT_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
          outputSchema: DEEP_ENDPOINT_OUTPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${DEEP_ENDPOINT_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${BATCH_ENDPOINT_PATH}`]: {
        price: config.batchPriceUsd,
        network: config.network,
        config: {
          description: BATCH_ENDPOINT_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: BATCH_ENDPOINT_INPUT_SCHEMA,
          outputSchema: BATCH_ENDPOINT_OUTPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${BATCH_ENDPOINT_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${COMPLIANCE_ENDPOINT_PATH}`]: {
        price: config.compliancePriceUsd,
        network: config.network,
        config: {
          description: COMPLIANCE_ENDPOINT_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${COMPLIANCE_ENDPOINT_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${TX_FIREWALL_PATH}`]: {
        price: config.txFirewallPriceUsd,
        network: config.network,
        config: {
          description: TX_FIREWALL_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: TX_FIREWALL_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${TX_FIREWALL_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${LAUNCH_RADAR_PATH}`]: {
        price: config.launchRadarPriceUsd,
        network: config.network,
        config: {
          description: LAUNCH_RADAR_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: LAUNCH_RADAR_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${LAUNCH_RADAR_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${X402_TRUST_PATH}`]: {
        price: "$0.005",
        network: config.network,
        config: {
          description: X402_TRUST_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: X402_TRUST_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${X402_TRUST_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${CLEAN_EXTRACT_PATH}`]: {
        price: "$0.005",
        network: config.network,
        config: {
          description: CLEAN_EXTRACT_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: CLEAN_EXTRACT_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${CLEAN_EXTRACT_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${WALLET_ALPHA_PATH}`]: {
        price: config.walletAlphaPriceUsd,
        network: config.network,
        config: {
          description: WALLET_ALPHA_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${WALLET_ALPHA_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${QUICK_VET_PATH}`]: {
        price: "$0.003",
        network: config.network,
        config: {
          description: QUICK_VET_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${QUICK_VET_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${BASE_GAS_ORACLE_PATH}`]: {
        price: "$0.002",
        network: config.network,
        config: {
          description: BASE_GAS_ORACLE_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: BASE_GAS_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${BASE_GAS_ORACLE_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${URL_PHISHING_PATH}`]: {
        price: "$0.005",
        network: config.network,
        config: {
          description: URL_PHISHING_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: URL_PHISHING_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${URL_PHISHING_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${LIVE_TOKEN_PRICE_PATH}`]: {
        price: "$0.002",
        network: config.network,
        config: {
          description: LIVE_TOKEN_PRICE_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: PAID_ENDPOINT_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${LIVE_TOKEN_PRICE_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${PREDICTION_ODDS_PATH}`]: {
        price: "$0.003",
        network: config.network,
        config: {
          description: PREDICTION_ODDS_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: PREDICTION_ODDS_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${PREDICTION_ODDS_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${BASENAME_RESOLVE_PATH}`]: {
        price: "$0.001",
        network: config.network,
        config: {
          description: BASENAME_RESOLVE_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: BASENAME_RESOLVE_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${BASENAME_RESOLVE_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${DEX_LIQUIDITY_QUOTE_PATH}`]: {
        price: "$0.002",
        network: config.network,
        config: {
          description: DEX_LIQUIDITY_QUOTE_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: DEX_LIQUIDITY_QUOTE_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${DEX_LIQUIDITY_QUOTE_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${WHALE_FLOW_SIGNAL_PATH}`]: {
        price: "$0.003",
        network: config.network,
        config: {
          description: WHALE_FLOW_SIGNAL_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: WHALE_FLOW_SIGNAL_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${WHALE_FLOW_SIGNAL_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${ARB_SPREAD_SCANNER_PATH}`]: {
        price: config.arbSpreadScannerPriceUsd,
        network: config.network,
        config: {
          description: ARB_SPREAD_SCANNER_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: ARB_SPREAD_SCANNER_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${ARB_SPREAD_SCANNER_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${WEB_EXTRACT_MD_PATH}`]: {
        price: "$0.002",
        network: config.network,
        config: {
          description: WEB_EXTRACT_MD_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: WEB_EXTRACT_MD_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${WEB_EXTRACT_MD_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${BASE_RPC_READ_PATH}`]: {
        price: "$0.001",
        network: config.network,
        config: {
          description: BASE_RPC_READ_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: BASE_RPC_READ_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${BASE_RPC_READ_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${DEFI_YIELD_RADAR_PATH}`]: {
        price: "$0.004",
        network: config.network,
        config: {
          description: DEFI_YIELD_RADAR_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: DEFI_YIELD_RADAR_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${DEFI_YIELD_RADAR_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${ARB_SIMULATE_PATH}`]: {
        price: "$0.001",
        network: config.network,
        config: {
          description: ARB_SIMULATE_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: ARB_SIMULATE_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${ARB_SIMULATE_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${SOLANA_TOKEN_AUDIT_PATH}`]: {
        price: "$0.004",
        network: config.network,
        config: {
          description: SOLANA_TOKEN_AUDIT_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: SOLANA_TOKEN_AUDIT_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${SOLANA_TOKEN_AUDIT_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${AGENT_WEB_SEARCH_PATH}`]: {
        price: "$0.003",
        network: config.network,
        config: {
          description: AGENT_WEB_SEARCH_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: AGENT_WEB_SEARCH_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${AGENT_WEB_SEARCH_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${PDF_TO_MARKDOWN_PATH}`]: {
        price: "$0.003",
        network: config.network,
        config: {
          description: PDF_TO_MARKDOWN_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: PDF_TO_MARKDOWN_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${PDF_TO_MARKDOWN_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${LLM_CHAT_PATH}`]: {
        price: LLM_CHAT_PRICE_USD,
        network: config.network,
        config: {
          description: LLM_CHAT_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: LLM_CHAT_INPUT_SCHEMA,
          resource: `${config.publicBaseUrl}${LLM_CHAT_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${PRE_TRADE_BUNDLE_PATH}`]: {
        price: PRE_TRADE_BUNDLE_PRICE_USD,
        network: config.network,
        config: {
          description:
            "Atomic 4-in-1 Pre-Trade Safety & Market Bundle (Live Price + Token Risk/Honeypot Audit + DEX Slippage + Whale Flow) returning unified ALLOW/CAUTION/BLOCK verdict with RFC8785 Ed25519 attestation ($0.006 USDC).",
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: {
            bodyType: "json",
            bodyFields: {
              address: { type: "string", required: true, description: "Base 0x ERC-20 address or Solana SPL mint" },
              chain: { type: "string", required: false, description: "base | ethereum | bsc | arbitrum | polygon | optimism | avalanche | monad | world | base-sepolia | solana" },
              symbol: { type: "string", required: false, description: "Optional token symbol" },
              tradeSizeUsd: { type: "number", required: false, description: "Trade size in USD (default 1000)" },
            },
          },
          resource: `${config.publicBaseUrl}${PRE_TRADE_BUNDLE_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${POLYMARKET_ARB_DETECTOR_PATH}`]: {
        price: POLYMARKET_ARB_DETECTOR_PRICE_USD,
        network: config.network,
        config: {
          description:
            "Polymarket CLOB Ask Dislocation & Mispricing Detector scanning active binary markets using real CLOB orderbook asks (YES ask + NO ask < $1.00 after fees), overpriced books, and spread dislocations ranked by netEdgePct ($0.01 USDC).",
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: {
            bodyType: "json",
            bodyFields: {
              query: { type: "string", required: false, description: "Optional topic filter" },
              minLiquidityUsd: { type: "number", required: false, description: "Min liquidity USD (default 5000)" },
              minEdgePct: { type: "number", required: false, description: "Min net edge % (default 0.2)" },
              limit: { type: "number", required: false, description: "Max results (default 15, max 40)" },
            },
          },
          resource: `${config.publicBaseUrl}${POLYMARKET_ARB_DETECTOR_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${PERP_LIQUIDATION_RADAR_PATH}`]: {
        price: PERP_LIQUIDATION_RADAR_PRICE_USD,
        network: config.network,
        config: {
          description:
            "Perpetual Futures Liquidation Cluster & Squeeze Radar returning per-symbol liquidationRiskScore (0-100), squeezeDirection, estimated long/short liquidation clusters, funding APR, and topShock ($0.008 USDC).",
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: {
            bodyType: "json",
            bodyFields: {
              symbols: { type: "array", required: false, description: "Perp symbols (default BTC,ETH,SOL,DOGE,XRP,BNB,AVAX,SUI)" },
              minRiskScore: { type: "number", required: false, description: "Minimum liquidationRiskScore 0-100 (default 0)" },
            },
          },
          resource: `${config.publicBaseUrl}${PERP_LIQUIDATION_RADAR_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${MEV_SLIPPAGE_SIMULATOR_PATH}`]: {
        price: MEV_SLIPPAGE_SIMULATOR_PRICE_USD,
        network: config.network,
        config: {
          description:
            "MEV Sandwich & AMM Slippage Simulator computing constant-product priceImpactBps, estimatedSlippageBps, sandwich profit exposure, MEV risk tier, recommendedChunks, and private-RPC advice ($0.008 USDC).",
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: {
            bodyType: "json",
            bodyFields: {
              tokenAddress: { type: "string", required: true, description: "EVM 0x token or Solana SPL mint" },
              tradeSizeUsd: { type: "number", required: false, description: "Order size USD (default 1000)" },
              chain: { type: "string", required: false, description: "base | ethereum | bsc | arbitrum | polygon | optimism | avalanche | monad | world | base-sepolia | solana (default base)" },
              side: { type: "string", required: false, description: "buy | sell (default buy)" },
              maxSlippageBps: { type: "number", required: false, description: "Max slippage bps (default 100)" },
            },
          },
          resource: `${config.publicBaseUrl}${MEV_SLIPPAGE_SIMULATOR_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${SMART_MONEY_PNL_PATH}`]: {
        price: SMART_MONEY_PNL_PRICE_USD,
        network: config.network,
        config: {
          description:
            "Smart-Money Wallet PnL & Copy-Trade Signal returning smartMoneyScore (0-100), estimatedWinRatePct, archetype, copyTradeSignal (FOLLOW/WATCH/IGNORE), and riskFlags on Base & Solana ($0.015 USDC).",
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: {
            bodyType: "json",
            bodyFields: {
              wallet: { type: "string", required: true, description: "EVM 0x or Solana base58 wallet" },
              chain: { type: "string", required: false, description: "base | ethereum | bsc | arbitrum | polygon | optimism | avalanche | monad | world | base-sepolia | solana (default base)" },
            },
          },
          resource: `${config.publicBaseUrl}${SMART_MONEY_PNL_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${CRYPTO_CATALYST_SIGNAL_PATH}`]: {
        price: CRYPTO_CATALYST_SIGNAL_PRICE_USD,
        network: config.network,
        config: {
          description:
            "Real-Time Crypto News Catalyst Signal extracting tickers, bullish/bearish direction, impactScore (0-100), catalystType, and overallBias ($0.008 USDC).",
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: {
            bodyType: "json",
            bodyFields: {
              symbol: { type: "string", required: false, description: "Optional ticker filter (e.g. BTC, ETH, SOL)" },
              limit: { type: "number", required: false, description: "Max catalysts (1-20, default 8)" },
            },
          },
          resource: `${config.publicBaseUrl}${CRYPTO_CATALYST_SIGNAL_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${SIGNED_COMPLIANCE_CERTIFICATE_PATH}`]: {
        price: SIGNED_COMPLIANCE_CERTIFICATE_PRICE_USD,
        network: config.network,
        config: {
          description:
            "Institutional RFC 8785 JCS + Ed25519 Signed Compliance Clearance Certificate (valid 15m) screening wallet sanctions/AML and optional counterparty contract risk ($0.05 USDC).",
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: {
            bodyType: "json",
            bodyFields: {
              wallet: { type: "string", required: true, description: "Wallet address to certify" },
              counterpartyContract: { type: "string", required: false, description: "Optional counterparty contract" },
              chain: { type: "string", required: false, description: "base | ethereum | bsc | arbitrum | polygon | optimism | avalanche | monad | world | base-sepolia | solana (default base)" },
              purpose: { type: "string", required: false, description: "Optional compliance purpose label" },
            },
          },
          resource: `${config.publicBaseUrl}${SIGNED_COMPLIANCE_CERTIFICATE_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${SIGNED_PRICE_ATTESTATION_PATH}`]: {
        price: SIGNED_PRICE_ATTESTATION_PRICE_USD,
        network: config.network,
        config: {
          description:
            "Institutional RFC 8785 JCS + Ed25519 Signed Multi-Venue Quorum Spot Price Attestation (valid 60s, >=2 venues) ($0.05 USDC).",
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: {
            bodyType: "json",
            bodyFields: {
              symbol: { type: "string", required: true, description: "Crypto ticker (e.g. BTC, ETH, SOL)" },
            },
          },
          resource: `${config.publicBaseUrl}${SIGNED_PRICE_ATTESTATION_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${MCP_SECURITY_EVAL_PATH}`]: {
        price: MCP_SECURITY_EVAL_PRICE_USD,
        network: config.network,
        config: {
          description:
            "Self-Serve Automated MCP & x402 Security Evaluator probing TLS/headers, RFC 9727 API Catalog, /.well-known/x402.json, MCP schema/annotations quality, and HTTP 402 fail-closed posture with Ed25519 attestation ($0.25 USDC).",
          mimeType: "application/json",
          maxTimeoutSeconds: 60,
          discoverable: true,
          inputSchema: {
            bodyType: "json",
            bodyFields: {
              targetUrl: {
                type: "string",
                required: true,
                description: "Public https:// MCP or x402 server URL to evaluate (alias: serverUrl)",
              },
              tier: {
                type: "string",
                required: false,
                description: "standard | comprehensive (default standard)",
              },
              timeoutMs: {
                type: "number",
                required: false,
                description: "Per-probe timeout in ms (1000-15000, default 5000)",
              },
            },
          },
          resource: `${config.publicBaseUrl}${MCP_SECURITY_EVAL_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${CHAT_COMPLETIONS_PATH}`]: {
        price: CHAT_COMPLETIONS_PRICE_USD,
        network: config.network,
        config: {
          description: CHAT_COMPLETIONS_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 300,
          discoverable: true,
          inputSchema: {
            bodyType: "json" as const,
            bodyFields: {
              model: { type: "string", required: false, description: "OpenAI-compatible model ID" },
              messages: { type: "array", required: true, description: "OpenAI chat messages array" },
            },
          },
          resource: `${config.publicBaseUrl}${CHAT_COMPLETIONS_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${ACTION_GATE_PATH}`]: {
        price: ACTION_GATE_PRICE_USD,
        network: config.network,
        config: {
          description: ACTION_GATE_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 300,
          discoverable: true,
          inputSchema: {
            bodyType: "json" as const,
            bodyFields: {
              actionType: { type: "string", required: false, description: "swap | transfer | approve | fetch_url | pay_x402 | call_contract" },
              target: { type: "string", required: true, description: "Target URL, 0x EVM address, or Solana address" },
              chain: { type: "string", required: false, description: "Target chain across 10 networks" },
            },
          },
          resource: `${config.publicBaseUrl}${ACTION_GATE_PATH}` as `${string}://${string}`,
        },
      },
      [`GET ${INSPECT_GET_PATH}`]: {
        price: INSPECT_GET_PRICE_USD,
        network: config.network,
        config: {
          description: INSPECT_GET_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 300,
          discoverable: true,
          resource: `${config.publicBaseUrl}${INSPECT_GET_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${MULTICHAIN_RPC_PATH}`]: {
        price: MULTICHAIN_RPC_PRICE_USD,
        network: config.network,
        config: {
          description: MULTICHAIN_RPC_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 300,
          discoverable: true,
          inputSchema: {
            bodyType: "json" as const,
            bodyFields: {
              chain: { type: "string", required: false, description: "10 supported chains: base, ethereum, bsc, arbitrum, polygon, optimism, avalanche, monad, world, solana" },
              method: { type: "string", required: true, description: "Read-only JSON-RPC method" },
              params: { type: "array", required: false, description: "JSON-RPC params array" },
            },
          },
          resource: `${config.publicBaseUrl}${MULTICHAIN_RPC_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${DEEP_RESEARCH_PATH}`]: {
        price: DEEP_RESEARCH_PRICE_USD,
        network: config.network,
        config: {
          description: DEEP_RESEARCH_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 300,
          discoverable: true,
          inputSchema: {
            bodyType: "json" as const,
            bodyFields: {
              query: { type: "string", required: true, description: "Research question" },
              maxSources: { type: "number", required: false, description: "1-6 sources" },
            },
          },
          resource: `${config.publicBaseUrl}${DEEP_RESEARCH_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${SCRAPE_STRUCTURED_PATH}`]: {
        price: SCRAPE_STRUCTURED_PRICE_USD,
        network: config.network,
        config: {
          description: SCRAPE_STRUCTURED_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 300,
          discoverable: true,
          inputSchema: {
            bodyType: "json" as const,
            bodyFields: {
              url: { type: "string", required: true, description: "Public https:// URL" },
            },
          },
          resource: `${config.publicBaseUrl}${SCRAPE_STRUCTURED_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${DOMAIN_INTEL_PATH}`]: {
        price: DOMAIN_INTEL_PRICE_USD,
        network: config.network,
        config: {
          description: DOMAIN_INTEL_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 300,
          discoverable: true,
          inputSchema: {
            bodyType: "json" as const,
            bodyFields: {
              domainOrUrl: { type: "string", required: true, description: "Domain or https:// URL" },
            },
          },
          resource: `${config.publicBaseUrl}${DOMAIN_INTEL_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${COMPANY_INTEL_PATH}`]: {
        price: COMPANY_INTEL_PRICE_USD,
        network: config.network,
        config: {
          description: COMPANY_INTEL_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 300,
          discoverable: true,
          inputSchema: {
            bodyType: "json" as const,
            bodyFields: {
              domainOrUrl: { type: "string", required: true, description: "Company or project domain / URL" },
              companyName: { type: "string", required: false, description: "Optional company/project name" },
            },
          },
          resource: `${config.publicBaseUrl}${COMPANY_INTEL_PATH}` as `${string}://${string}`,
        },
      },
      [`POST ${FULL_DUE_DILIGENCE_PATH}`]: {
        price: FULL_DUE_DILIGENCE_PRICE_USD,
        network: config.network,
        config: {
          description: FULL_DUE_DILIGENCE_DESCRIPTION,
          mimeType: "application/json",
          maxTimeoutSeconds: 300,
          discoverable: true,
          inputSchema: {
            bodyType: "json" as const,
            bodyFields: {
              address: { type: "string", required: true, description: "EVM 0x address or Solana mint/wallet" },
              chain: { type: "string", required: false, description: "Chain slug (default base; auto-detects Solana)" },
              projectUrl: { type: "string", required: false, description: "Optional project URL" },
            },
          },
          resource: `${config.publicBaseUrl}${FULL_DUE_DILIGENCE_PATH}` as `${string}://${string}`,
        },
      },
      ...Object.fromEntries(
        UTILITY_AI_SPECS.map((spec) => [
          `${spec.method} ${spec.path}`,
          {
            price: spec.priceUsd,
            network: config.network,
            config: {
              description: spec.description,
              mimeType: "application/json",
              maxTimeoutSeconds: 60,
              discoverable: true,
              ...(spec.method === "POST"
                ? { inputSchema: { bodyType: "json" as const, bodyFields: {} } }
                : {}),
              resource: `${config.publicBaseUrl}${spec.path}` as `${string}://${string}`,
            },
          },
        ])
      ),
    },
    config.facilitatorConfig
  );

  app.use(async (req: Request, res: Response, next: NextFunction) => {
    const normalizedPath = req.path.replace(/\/+$/, "").toLowerCase();
    const reqMethodUpper = req.method.toUpperCase();
    const tierPriceUsd =
      reqMethodUpper === "POST" || (reqMethodUpper === "GET" && paidGetPaths.has(normalizedPath))
        ? paidRoutePriceMap[normalizedPath]
        : undefined;

    if (!tierPriceUsd) {
      next();
      return;
    }

    // Pre-settlement Paid-on-Proof validation for MCP Security Evaluator:
    // Reject malformed URLs or private/SSRF targets with HTTP 400 BEFORE any payment settlement ($0 charged).
    if (normalizedPath === MCP_SECURITY_EVAL_PATH && reqMethodUpper === "POST") {
      const rawBody = req.body as Record<string, unknown> | undefined;
      const hasExplicitUrl =
        rawBody &&
        typeof rawBody === "object" &&
        !Array.isArray(rawBody) &&
        ("targetUrl" in rawBody || "serverUrl" in rawBody);
      if (hasExplicitUrl) {
        const preParsed = McpEvalRequestSchema.safeParse(rawBody);
        if (!preParsed.success) {
          res.status(400).json({
            error: "INVALID_REQUEST_BODY",
            message: "MCP Security Eval request failed pre-settlement validation; payment was not settled.",
            charged: false,
            chargeOnError: false,
            chargeReason: "Pre-settlement schema validation failed ($0 charged).",
            issues: preParsed.error.issues,
          });
          return;
        }
        try {
          await assertSafePublicUrlWithDns(preParsed.data.targetUrl, options.dnsLookup);
        } catch (err) {
          const msg = err instanceof Error ? err.message : "Target URL blocked by SSRF protection";
          res.status(400).json({
            error: "SSRF_BLOCKED",
            message: `${msg}; payment was not settled.`,
            charged: false,
            chargeOnError: false,
            chargeReason: "Pre-settlement SSRF protection rejected private/disallowed target ($0 charged).",
          });
          return;
        }
      }
    }

    // Rail 05: RapidAPI & APIHub Marketplace Proxy-Secret Settlement
    // When RAPIDAPI_PROXY_SECRET or APIHUB_PROXY_SECRET is configured, verified marketplace gateway
    // requests bypass HTTP 402 so credit-card & monthly-subscription developers can call all endpoints seamlessly.
    const proxyAuth = matchMarketplaceProxySecret(req);
    if (proxyAuth.matched) {
      res.setHeader("X-Payment-Verified", "true");
      res.setHeader("X-PAYMENT-RAIL", proxyAuth.rail);
      res.locals.paymentRail = proxyAuth.rail;
      res.locals.payer = proxyAuth.payer;
      next();
      return;
    }

    // Payer-Bound Idempotency-Key Replay Protection across all paid x402 endpoints:
    // Scoped by caller/payer identity (${payerOrKeyOrIp}:${method}:${path}:${idempotencyKey}) so an
    // unauthenticated caller or different payer can NEVER replay another payer's settled response for free.
    const rawIdempotencyKey = req.header("Idempotency-Key");
    if (rawIdempotencyKey !== undefined) {
      const validKey = IdempotencyStore.validateKey(rawIdempotencyKey);
      if (!validKey) {
        res.status(400).json({
          error: "INVALID_IDEMPOTENCY_KEY",
          message: "Idempotency-Key header must be 1-128 printable ASCII characters; payment was not settled.",
        });
        return;
      }
      const idemApiKey = extractApiKeyFromReq(req);
      const idemPaymentSig = req.header("PAYMENT-SIGNATURE") || req.header("X-PAYMENT");
      const idemWalletPayer = idemPaymentSig
        ? await verifyXPaymentHeaderPayer(idemPaymentSig, config)
        : null;
      const idemEthTx = req.header("X-PAYMENT-ETH-TX")?.trim();
      const idemClientIp = resolveTrustedClientIp(req);
      const idemCallerIdentity = idemApiKey
        ? `apikey:${hashApiKey(idemApiKey)}`
        : idemWalletPayer
          ? `wallet:${idemWalletPayer.toLowerCase()}`
          : idemEthTx
            ? `ethtx:${idemEthTx.toLowerCase()}`
            : `ip:${idemClientIp}`;
      const idemScope = IdempotencyStore.buildScopeKey(idemCallerIdentity, req.method, normalizedPath);

      const bodyHash = IdempotencyStore.computeBodyHash(req.body);
      const lookup = idempotencyStore.lookup(idemScope, validKey, bodyHash);
      if (lookup.status === "CONFLICT") {
        res.status(409).json({
          error: "IDEMPOTENCY_KEY_CONFLICT",
          message:
            "Idempotency-Key was already used with a different request payload; payment was not settled.",
        });
        return;
      }
      if (lookup.status === "IN_FLIGHT") {
        res.setHeader("Retry-After", "1");
        res.status(409).json({
          error: "IDEMPOTENCY_KEY_IN_PROGRESS",
          message:
            "A paid request with this Idempotency-Key is currently in progress; retry shortly without re-paying.",
        });
        return;
      }
      if (lookup.status === "HIT") {
        res.setHeader("Idempotency-Key", validKey);
        res.setHeader("X-Idempotency-Replayed", "true");
        res.setHeader("X-Oracle-Cache", "IDEMPOTENCY_HIT");
        res.setHeader("X-Payment-Verified", "true");
        res.setHeader("X-BaseGuard-Schema-Valid", "true");
        res.status(lookup.entry.statusCode).json(lookup.entry.responseBody);
        return;
      }

      // On MISS: lock in-flight if carrying a payment header/key to block concurrent double-charge races,
      // and commit to IdempotencyStore ONLY on res.on("finish") with 2xx AFTER settlement succeeds.
      const hasPaymentAttempt = Boolean(
        req.header("X-PAYMENT") ||
          req.header("PAYMENT-SIGNATURE") ||
          req.header("X-PAYMENT-ETH-TX") ||
          idemApiKey
      );
      if (hasPaymentAttempt) {
        idempotencyStore.acquireInFlight(idemScope, validKey, bodyHash);
      }

      let captured2xxBody: unknown = undefined;
      let captured2xxStatus = 200;
      const origJsonForIdem = res.json.bind(res);
      res.json = ((body: unknown) => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          captured2xxBody = body;
          captured2xxStatus = res.statusCode;
          res.setHeader("Idempotency-Key", validKey);
        }
        return origJsonForIdem(body);
      }) as Response["json"];

      res.on("finish", () => {
        if (res.statusCode >= 200 && res.statusCode < 300 && captured2xxBody !== undefined) {
          idempotencyStore.save(idemScope, validKey, bodyHash, captured2xxStatus, captured2xxBody);
        } else if (hasPaymentAttempt) {
          idempotencyStore.releaseInFlight(idemScope, validKey);
        }
      });
      res.on("close", () => {
        if (!res.writableEnded && hasPaymentAttempt) {
          idempotencyStore.releaseInFlight(idemScope, validKey);
        }
      });
    }

    const attachEd25519Attestation = (targetPath: string, body: unknown): unknown => {
      if (body && typeof body === "object" && !Array.isArray(body)) {
        const record = body as Record<string, unknown>;
        if (!("ed25519Attestation" in record)) {
          const edAttest = attestationSigner.signPayload(targetPath, config.payTo, record);
          res.setHeader("X-Attestation-Signature", edAttest.signature);
          res.setHeader("X-Attestation-Key-Id", edAttest.keyId);
          res.setHeader("X-Attestation-Payload-Hash", edAttest.payloadHash);
          return {
            ...record,
            ed25519Attestation: edAttest,
          };
        }
      }
      return body;
    };

    const prepaidApiKey = extractApiKeyFromReq(req);
    if (prepaidApiKey) {
      const baseCostMicroUsd = parseUsdToMicroUsd(tierPriceUsd);
      const existingAcct = creditStore.getAccount(prepaidApiKey);
      const { buyerId } = extractBuyerIdentity(req);
      const profileCalls = buyerRetention.getProfile(buyerId)?.paidCalls ?? 0;
      const effectiveCalls = Math.max(profileCalls, existingAcct?.totalCalls ?? 0);
      const effectiveTier = computeLoyaltyTier(effectiveCalls).tier;
      const rebatePercent = computeRebatePercent(effectiveTier);
      const costMicroUsd =
        rebatePercent > 0
          ? Math.max(1, Math.round((baseCostMicroUsd * (100 - rebatePercent)) / 100))
          : baseCostMicroUsd;

      const charged = creditStore.charge(prepaidApiKey, costMicroUsd);
      if (!charged.ok) {
        res.status(402).json({
          x402Version: 2,
          error: "INSUFFICIENT_CREDITS",
          message: `API key balance ($${(charged.balanceMicroUsd / 1_000_000).toFixed(6)}) is below ${tierPriceUsd}. Top up via POST ${config.publicBaseUrl}/api/v1/credits/topup.`,
          creditsPlansUrl: `${config.publicBaseUrl}/api/v1/credits/plans`,
        });
        return;
      }

      res.locals.paymentRail = "PREPAID_API_KEY";
      const origKeyJson = res.json.bind(res);
      res.json = ((body: unknown) => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          res.setHeader("X-PAYMENT-RAIL", "PREPAID_API_KEY");
          res.setHeader("X-Payment-Verified", "true");
          res.setHeader("X-BaseGuard-Schema-Valid", "true");
          res.setHeader("X-BaseGuard-Rebate-Percent", String(rebatePercent));
          res.setHeader(
            "X-BaseGuard-Credits-Remaining-Usd",
            (charged.balanceMicroUsd / 1_000_000).toFixed(6)
          );
          return origKeyJson(attachEd25519Attestation(normalizedPath, body));
        }
        return origKeyJson(body);
      }) as Response["json"];

      res.on("finish", () => {
        if (res.statusCode >= 400) {
          creditStore.refund(prepaidApiKey, costMicroUsd);
        }
      });

      next();
      return;
    }

    const ethTxHeader = req.header("X-PAYMENT-ETH-TX");
    if (ethTxHeader) {
      const verification = await verifyEthOrWethPayment({
        txHashRaw: ethTxHeader,
        payTo: config.payTo,
        priceUsd: tierPriceUsd,
        network: config.network,
        verifier: ethPaymentVerifier,
        replayGuard: ethReplayGuard,
      });

      if (!verification.ok) {
        res.locals.forensicFailureReason = verification.code;
        res.status(402).json({
          x402Version: 2,
          error: verification.code,
          message: verification.message,
          alternativePaymentRails: buildAlternativePaymentRails(tierPriceUsd),
        });
        return;
      }

      res.locals.ethSettlement = verification;
      const ethSettlementB64 = Buffer.from(
        JSON.stringify({
          success: true,
          transaction: verification.txHash,
          network: config.network,
          payer: verification.payer,
          asset: verification.asset,
          paymentRail: verification.paymentRail,
        })
      ).toString("base64");
      const origEthJson = res.json.bind(res);
      res.json = ((body: unknown) => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          res.setHeader("X-PAYMENT-RAIL", verification.paymentRail);
          res.setHeader("X-PAYMENT-RESPONSE", ethSettlementB64);
          res.setHeader("PAYMENT-RESPONSE", ethSettlementB64);
          res.setHeader("X-Payment-Verified", "true");
          res.setHeader("X-BaseGuard-Schema-Valid", "true");
          return origEthJson(attachEd25519Attestation(normalizedPath, body));
        }
        return origEthJson(body);
      }) as Response["json"];

      // Commit replay lock to disk on 2xx; release lock if handler rejects with 400/500
      res.on("finish", () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          ethReplayGuard.commit(verification.txHash);
        } else if (res.statusCode >= 400) {
          ethReplayGuard.release(verification.txHash);
        }
      });

      next();
      return;
    }

    // Route non-Base x402 v2 payments (Solana, Polygon, Arbitrum, Avalanche, BSC)
    // through PayAI Facilitator with strict Paid-on-Proof settlement (settle ONLY on 2xx).
    // Base (eip155:8453 / base-sepolia) is untouched and flows directly to primary Coinbase CDP.
    if (isPayAiMultiChainActive) {
      const payAiPayment = parsePayAiPaymentHeader({
        paymentSignatureHeader: req.header("PAYMENT-SIGNATURE"),
        xPaymentHeader: req.header("X-PAYMENT"),
      });

      if (payAiPayment) {
        const inFlightKey = computePayAiInFlightKey(payAiPayment);
        if (payAiInFlightSignatures.has(inFlightKey)) {
          res.status(409).json({
            x402Version: 2,
            error: "PAYMENT_SIGNATURE_IN_FLIGHT",
            message: "Duplicate concurrent request with the same payment signature is already in flight.",
            chargeOnError: false,
            network: payAiPayment.spec.caip2,
          });
          return;
        }
        payAiInFlightSignatures.add(inFlightKey);
        let settlingInFlight = false;
        let lockReleased = false;
        const releaseInFlightLock = () => {
          if (lockReleased) return;
          lockReleased = true;
          clearTimeout(lockSafetyTimer);
          payAiInFlightSignatures.delete(inFlightKey);
        };
        // Safety-net TTL only if a handler hangs indefinitely without finishing or settling;
        // NEVER release on res "close" so client disconnects mid-handler/mid-settlement
        // cannot bypass the concurrent verify->settle lock.
        const lockSafetyTimer = setTimeout(releaseInFlightLock, 60_000);
        lockSafetyTimer.unref();
        res.once("finish", () => {
          if (!settlingInFlight) {
            releaseInFlightLock();
          }
        });

        const payAiResource = `${config.publicBaseUrl}${normalizedPath}`;
        const paymentRequirements = buildPayAiRequirementForNetwork({
          spec: payAiPayment.spec,
          priceUsd: tierPriceUsd,
          evmPayTo: config.payTo,
          solanaPayTo: resolveSolanaPayTo(config.solanaPayTo),
          resource: payAiResource,
          solanaFeePayer: payAiClient.getCachedSolanaFeePayer(),
        });

        let verifyRes;
        try {
          verifyRes = await payAiClient.verify({
            x402Version: payAiPayment.x402Version,
            paymentPayload: payAiPayment.decodedPayload,
            paymentRequirements,
          });
        } catch (err) {
          releaseInFlightLock();
          throw err;
        }

        if (!verifyRes.isValid) {
          releaseInFlightLock();
          res.locals.forensicFailureReason = verifyRes.invalidReason || "PAYAI_PAYMENT_INVALID";
          res.status(402).json({
            x402Version: 2,
            error: verifyRes.invalidReason || "PAYAI_PAYMENT_INVALID",
            chargeOnError: false,
            network: payAiPayment.spec.caip2,
            accepts: [paymentRequirements],
          });
          return;
        }

        const payAiRail = `${payAiPayment.spec.facilitator}-x402-${payAiPayment.spec.chainSlug}`;
        res.locals.payAiPayment = {
          payer: verifyRes.payer ?? null,
          network: payAiPayment.spec.caip2,
          chainSlug: payAiPayment.spec.chainSlug,
          paymentRail: payAiRail,
        };

        const origPayAiJson = res.json.bind(res);
        let payAiSettled = false;
        res.json = ((body: unknown) => {
          if (res.statusCode >= 400 || payAiSettled) {
            // Paid-on-Proof: 4xx/5xx (including 503) is NEVER settled -> $0 charged
            return origPayAiJson(body);
          }
          payAiSettled = true;
          settlingInFlight = true;
          void (async () => {
            try {
              const settleRes = await payAiClient.settle({
                x402Version: payAiPayment.x402Version,
                paymentPayload: payAiPayment.decodedPayload,
                paymentRequirements,
              });
              if (!settleRes.success) {
                res.locals.forensicFailureReason = settleRes.errorReason || "PAYAI_SETTLE_FAILED";
                if (!res.writableEnded) {
                  res.status(402);
                  origPayAiJson({
                    x402Version: 2,
                    error: settleRes.errorReason || "PAYAI_SETTLE_FAILED",
                    chargeOnError: false,
                    network: payAiPayment.spec.caip2,
                  });
                }
                return;
              }
              const settlementB64 = Buffer.from(
                JSON.stringify({
                  success: true,
                  transaction: settleRes.transaction ?? null,
                  network: settleRes.network ?? payAiPayment.spec.caip2,
                  payer: settleRes.payer ?? verifyRes.payer ?? null,
                  paymentRail: payAiRail,
                  facilitator: payAiPayment.spec.facilitator,
                })
              ).toString("base64");
              if (!res.writableEnded) {
                res.setHeader("X-PAYMENT-RAIL", payAiRail);
                res.setHeader("X-PAYMENT-RESPONSE", settlementB64);
                res.setHeader("PAYMENT-RESPONSE", settlementB64);
                res.setHeader("X-Payment-Verified", "true");
                res.setHeader("X-BaseGuard-Schema-Valid", "true");
                origPayAiJson(attachEd25519Attestation(normalizedPath, body));
              }
            } catch (err) {
              res.locals.forensicFailureReason =
                err instanceof Error ? err.message : "PAYAI_SETTLE_ERROR";
              if (!res.writableEnded) {
                res.status(502);
                origPayAiJson({
                  x402Version: 2,
                  error: "PAYAI_SETTLE_ERROR",
                  chargeOnError: false,
                  network: payAiPayment.spec.caip2,
                });
              }
            } finally {
              settlingInFlight = false;
              releaseInFlightLock();
            }
          })();
          return res;
        }) as Response["json"];

        next();
        return;
      }
    }

    // Bridge x402 v2 PAYMENT-SIGNATURE header -> v1 X-PAYMENT for seamless dual-protocol settlement.
    // Tolerates base64url encoding, string x402Version, v2 envelopes sent in X-PAYMENT,
    // and v1 envelopes sent in PAYMENT-SIGNATURE. Never relaxes verification itself.
    const v2PaymentSig = req.header("PAYMENT-SIGNATURE");
    const inboundV1Payment = req.header("X-PAYMENT");
    res.locals.x402InboundV2Header = v2PaymentSig ?? null;
    res.locals.x402InboundV1Header = inboundV1Payment ?? null;
    if (v2PaymentSig && !inboundV1Payment) {
      const bridged = bridgePaymentSignatureToV1(v2PaymentSig, config.network);
      res.locals.x402BridgeOutcome = bridged.outcome;
      if (bridged.xPayment) {
        req.headers["x-payment"] = bridged.xPayment;
      } else {
        // Malformed header will be rejected with 402 by x402Middleware
        res.locals.forensicFailureReason = bridged.reason ?? "MALFORMED_PAYMENT_SIGNATURE";
      }
    } else if (inboundV1Payment) {
      const bridgedV1 = bridgeXPaymentIfV2(inboundV1Payment, config.network);
      if (bridgedV1?.xPayment) {
        req.headers["x-payment"] = bridgedV1.xPayment;
        res.locals.x402BridgeOutcome = "bridged_v2_in_x_payment";
      }
    }

    // Redacted diagnostics for failed payment verification (400/402 after a payment
    // header was supplied). Logs structural facts only: never signatures, nonces,
    // keys, secrets or raw header bytes.
    if (v2PaymentSig || inboundV1Payment) {
      const originalJsonForDiag = res.json.bind(res);
      let diagLogged = false;
      res.json = ((body: unknown) => {
        if (!diagLogged && (res.statusCode === 400 || res.statusCode === 402)) {
          diagLogged = true;
          try {
            const b = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : null;
            const diag = buildPaymentDiagnostics({
              route: normalizedPath,
              method: req.method,
              status: res.statusCode,
              paymentSignature: typeof res.locals.x402InboundV2Header === "string" ? res.locals.x402InboundV2Header : undefined,
              xPayment: typeof res.locals.x402InboundV1Header === "string" ? res.locals.x402InboundV1Header : undefined,
              bridgeOutcome: typeof res.locals.x402BridgeOutcome === "string" ? res.locals.x402BridgeOutcome : null,
              forensicReason: typeof res.locals.forensicFailureReason === "string" ? res.locals.forensicFailureReason : null,
              responseError: b && typeof b.error === "string" ? b.error : null,
            });
            console.warn(JSON.stringify(diag));
          } catch {
            // Diagnostics must never affect payment handling.
          }
        }
        return originalJsonForDiag(body);
      }) as Response["json"];
    }

    // Keyless Free Tier: strictly allowlisted 5 low-cost starter endpoints for unauthenticated callers.
    // Requests carrying ANY API key, Bearer auth, or payment header NEVER fall into the keyless tier.
    const hasAnyAuthOrPaymentHeader = Boolean(
      prepaidApiKey ||
        req.header("x-api-key")?.trim() ||
        req.header("x-baseguard-key")?.trim() ||
        req.header("authorization")?.trim() ||
        ethTxHeader ||
        req.header("PAYMENT-SIGNATURE")?.trim() ||
        req.header("X-PAYMENT")?.trim()
    );

    if (!hasAnyAuthOrPaymentHeader && keylessStore.config.enabled) {
      // Resolve whether this request explicitly opted into the keyless free tier:
      // - Remote MCP (/mcp) loopback forwarding activates keyless automatically for the 5 starter tools.
      // - Direct HTTP callers must pass "X-BaseGuard-Free-Trial: 1" (or "true") so default unauthenticated
      //   probes from x402scan, Coinbase Bazaar, PayAI, and x402-fetch ALWAYS receive HTTP 402 Payment Required.
      const remoteAddr = String(req.socket?.remoteAddress || req.ip || "");
      const isLoopbackReq =
        remoteAddr === "127.0.0.1" || remoteAddr === "::1" || remoteAddr === "::ffff:127.0.0.1";
      const providedInternalKeylessToken = req.header("X-BaseGuard-Internal-Keyless-Token")?.trim();
      let isValidInternalMcpKeyless = false;
      if (isLoopbackReq && providedInternalKeylessToken) {
        const a = Buffer.from(internalKeylessToken, "utf8");
        const b = Buffer.from(providedInternalKeylessToken, "utf8");
        isValidInternalMcpKeyless = a.length === b.length && crypto.timingSafeEqual(a, b);
      }
      const rawFreeTrialHdr = req.header("X-BaseGuard-Free-Trial")?.trim().toLowerCase();
      const optedIntoHttpFreeTrial = rawFreeTrialHdr === "1" || rawFreeTrialHdr === "true";

      if (isKeylessAllowlisted(normalizedPath) && (isValidInternalMcpKeyless || optedIntoHttpFreeTrial)) {
        const keylessClientIp =
          (isValidInternalMcpKeyless ? req.header("X-BaseGuard-Internal-Keyless-Ip")?.trim() : undefined) ||
          resolveTrustedClientIp(req);

        const quota = keylessStore.consume(keylessClientIp, normalizedPath);
        res.setHeader("X-BaseGuard-Tier", "keyless");
        res.setHeader("X-BaseGuard-Quota-Limit", String(quota.limit));
        res.setHeader("X-BaseGuard-Quota-Remaining", String(quota.remaining));
        res.setHeader("X-BaseGuard-Quota-Reset", quota.resetAt);

        if (quota.allowed) {
          res.locals.paymentRail = "KEYLESS_FREE";
          res.locals.keylessQuota = quota;
          const origKeylessJson = res.json.bind(res);
          res.json = ((body: unknown) => {
            if (res.statusCode >= 200 && res.statusCode < 300) {
              res.setHeader("X-PAYMENT-RAIL", "KEYLESS_FREE");
              return origKeylessJson(formatKeylessJsonBody(body, quota, config.publicBaseUrl));
            }
            return origKeylessJson(body);
          }) as Response["json"];
          next();
          return;
        }

        if (quota.reason === "burst_limit_exceeded") {
          res.setHeader("Retry-After", String(quota.retryAfterSec));
          res.status(429).json({
            error: "KEYLESS_BURST_LIMIT_EXCEEDED",
            message: `Keyless free tier burst limit (${keylessStore.config.burstPerMin} requests/min) exceeded. Retry in ${quota.retryAfterSec}s or upgrade for <100ms unlimited access.`,
            retryAfterSec: quota.retryAfterSec,
            keylessQuota: {
              tier: "keyless_free",
              remaining: quota.remaining,
              limit: quota.limit,
              resetAt: quota.resetAt,
              burstPerMin: keylessStore.config.burstPerMin,
            },
            agentUpgradeHint: `Fund a prepaid API key from $1 at ${config.publicBaseUrl}/credits (header X-API-Key: bg_live_...) or pay per call via x402 USDC at ${config.publicBaseUrl} to bypass keyless rate limits and unlock all 68 endpoints + Ed25519 signed receipts.`,
          });
          return;
        }

        if (quota.reason === "daily_limit_exceeded") {
          // Fall through to x402Middleware so HTTP 402 keeps full x402 payment requirements intact
          res.locals.keylessExhausted = quota;
        }
      } else {
        // Standard unauthenticated HTTP call (or paid-only endpoint): keep HTTP 402 intact and attach starter hint
        res.locals.keylessPaidOnlyHint = true;
      }
    }

    // Mirror X-PAYMENT-RESPONSE -> canonical x402 v2 PAYMENT-RESPONSE + X-Payment-Verified: true on settled 200 OK
    const origSetHeader = res.setHeader.bind(res);
    res.setHeader = ((name: string, value: number | string | readonly string[]) => {
      const out = origSetHeader(name, value);
      if (name.toLowerCase() === "x-payment-response" && typeof value === "string") {
        origSetHeader("PAYMENT-RESPONSE", value);
        origSetHeader("X-Payment-Verified", "true");
      }
      return out;
    }) as Response["setHeader"];

    // Emit canonical x402 v2 PAYMENT-REQUIRED base64 header alongside v1 body + alternativePaymentRails
    const originalJson = res.json.bind(res);
    res.json = ((body: unknown) => {
      if (res.statusCode >= 200 && res.statusCode < 300) {
        res.setHeader("X-BaseGuard-Schema-Valid", "true");
        return originalJson(attachEd25519Attestation(normalizedPath, body));
      }
      if (res.statusCode === 402 && body && typeof body === "object" && !Array.isArray(body)) {
        res.removeHeader("X-BaseGuard-Schema-Valid");
        const b = body as Record<string, unknown>;
        if (!res.locals.forensicFailureReason) {
          res.locals.forensicFailureReason = typeof b.error === "string" ? b.error : null;
        }
        const acceptsArr = Array.isArray(b.accepts)
          ? (b.accepts as Array<Record<string, unknown>>)
          : [];
        if (acceptsArr.length > 0) {
          const first = acceptsArr[0];
          const bazaarExampleByPath: Record<
            string,
            { body: Record<string, unknown>; outputExample: Record<string, unknown> }
          > = {
            [PAID_ENDPOINT_PATH]: {
              body: { address: config.networkMeta.usdcAddress, chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                deterministic: true,
                risk: { score: 15, verdict: "SAFE", recommendedAction: "ALLOW" },
                gasShield: { revertProbability: 0.02, blockFailedExecution: false },
                attestation: { algorithm: "sha256", payloadHash: "0x..." },
              },
            },
            [DEEP_ENDPOINT_PATH]: {
              body: { address: config.networkMeta.usdcAddress, chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "deep-honeypot",
                risk: { score: 15, verdict: "SAFE", recommendedAction: "ALLOW" },
                honeypotAnalysis: { isLikelyHoneypot: false, hasActiveLiquidityPool: true },
                attestation: { algorithm: "sha256", payloadHash: "0x..." },
              },
            },
            [BATCH_ENDPOINT_PATH]: {
              body: {
                addresses: [
                  config.networkMeta.usdcAddress,
                  "0x4200000000000000000000000000000000000006",
                ],
                chain: config.network,
              },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "batch-audit",
                summary: { totalAudited: 2, safeCount: 2, criticalCount: 0 },
                attestation: { algorithm: "sha256", payloadHash: "0x..." },
              },
            },
            [COMPLIANCE_ENDPOINT_PATH]: {
              body: { address: config.networkMeta.usdcAddress, chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "wallet-compliance",
                compliance: { isSanctioned: false, verdict: "SAFE", recommendedAction: "ALLOW" },
                attestation: { algorithm: "sha256", payloadHash: "0x..." },
              },
            },
            [TX_FIREWALL_PATH]: {
              body: {
                to: config.networkMeta.usdcAddress,
                data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000deadffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                chain: config.network,
              },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "tx-firewall",
                risk: { score: 25, verdict: "CAUTION", recommendedAction: "REQUIRE_MANUAL_REVIEW" },
                decodedCall: { signature: "approve(address,uint256)", isUnlimitedApproval: true },
              },
            },
            [LAUNCH_RADAR_PATH]: {
              body: { limit: 5, minLiquidityUsd: 5000 },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "launch-radar",
                chain: "base",
                count: 1,
                tokens: [
                  {
                    address: "0x4200000000000000000000000000000000000006",
                    symbol: "WETH",
                    dex: "uniswap-v3",
                    priceUsd: 3425.18,
                    liquidityUsd: 98500000,
                    flashloanTrapRisk: false,
                    safetyVerdict: "SAFE",
                  },
                ],
              },
            },
            [X402_TRUST_PATH]: {
              body: { url: `${config.publicBaseUrl}${PAID_ENDPOINT_PATH}`, method: "POST" },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "x402-trust-check",
                isValidX402: true,
                trust: { trustScore: 100, verdict: "SAFE", recommendedAction: "ALLOW" },
              },
            },
            [CLEAN_EXTRACT_PATH]: {
              body: { url: `${config.publicBaseUrl}/docs`, maxChars: 8000 },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "clean-extract",
                tokenSavings: { tokensSaved: 4200, compressionRatio: 0.12 },
                content: "Clean extracted text...",
              },
            },
            [WALLET_ALPHA_PATH]: {
              body: { address: config.payTo, chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "wallet-alpha-profile",
                profile: { walletTier: "ACTIVE_TRADER", isSanctioned: false },
              },
            },
            [QUICK_VET_PATH]: {
              body: { address: config.networkMeta.usdcAddress, chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "quick-vet",
                risk: { score: 0, verdict: "SAFE", recommendedAction: "ALLOW" },
                signals: { isUpgradeableProxy: false, flags: [] },
              },
            },
            [BASE_GAS_ORACLE_PATH]: {
              body: { chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "base-gas-oracle",
                gas: { baseFeePerGasGwei: 0.01, congestionLevel: "LOW" },
                estimatedTxCostUsd: { erc20Transfer65kGas: 0.0024, dexSwap185kGas: 0.0069 },
              },
            },
            [URL_PHISHING_PATH]: {
              body: { url: config.publicBaseUrl },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "url-phishing-check",
                risk: { score: 0, verdict: "SAFE", recommendedAction: "ALLOW" },
                findings: [],
              },
            },
            [LIVE_TOKEN_PRICE_PATH]: {
              body: { address: config.networkMeta.usdcAddress, chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "live-token-price",
                market: { priceUsd: 1.0, volume24hUsd: 45000000, totalLiquidityUsd: 120000000 },
              },
            },
            [PREDICTION_ODDS_PATH]: {
              body: { query: "bitcoin", limit: 5 },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "prediction-market-odds",
                count: 5,
                markets: [{ question: "Will BTC reach ...?", probabilities: [0.62, 0.38] }],
              },
            },
            [BASENAME_RESOLVE_PATH]: {
              body: { query: "jesse.base.eth" },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "basename-resolve",
                direction: "forward",
                resolved: true,
                name: "jesse.base.eth",
                address: "0x2211d1D0020DAEA8039E46Cf1367962070d77DA9",
              },
            },
            [DEX_LIQUIDITY_QUOTE_PATH]: {
              body: { tokenAddress: "0x4200000000000000000000000000000000000006", tradeSizeUsd: 1000, chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "dex-liquidity-quote",
                priceUsd: 3425.18,
                estimatedSlippageBps: 2,
                executionRisk: "LOW",
                maxRecommendedTradeUsd: 492500,
              },
            },
            [WHALE_FLOW_SIGNAL_PATH]: {
              body: { tokenAddress: "0x4200000000000000000000000000000000000006", chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "whale-flow-signal",
                signal: "ACCUMULATION",
                whaleActivityScore: 72,
                buyPressureRatio: 0.612,
              },
            },
            [ARB_SPREAD_SCANNER_PATH]: {
              body: {
                tokenAddress: "0x4200000000000000000000000000000000000006",
                tradeSizeUsd: 5000,
                chain: config.network,
              },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "arb-spread-scanner",
                poolCount: 4,
                grossSpreadBps: 100,
                estimatedNetSpreadBps: 37.38,
                estimatedNetProfitUsd: 18.67,
                actionable: true,
              },
            },
            [WEB_EXTRACT_MD_PATH]: {
              body: { url: `${config.publicBaseUrl}/docs`, maxChars: 12000, includeLinks: true },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "web-extract-md",
                tokenSavings: { tokensSaved: 3200, compressionRatio: 0.14 },
                markdown: "# BaseGuard Docs...",
              },
            },
            [BASE_RPC_READ_PATH]: {
              body: { method: "eth_blockNumber", params: [], chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "base-rpc-read",
                method: "eth_blockNumber",
                result: "0x18a2f10",
              },
            },
            [DEFI_YIELD_RADAR_PATH]: {
              body: { chain: "Base", minTvlUsd: 100000, stablecoinOnly: false, limit: 10 },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "defi-yield-radar",
                count: 10,
                pools: [{ protocol: "aave-v3", symbol: "USDC", tvlUsd: 12000000, apyPct: 5.8 }],
              },
            },
            [ARB_SIMULATE_PATH]: {
              body: {
                loanToken: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                midToken: "0x4200000000000000000000000000000000000006",
                flashLoanAmountWei: "1000000000",
                router1: "0x2626664c2603336E57B271c5C0b26F421741e481",
                router2: "0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5",
              },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "arb-simulate",
                simulation: { status: "SIMULATED_OK", willRevert: false, safeToBroadcast: true },
              },
            },
            [SOLANA_TOKEN_AUDIT_PATH]: {
              body: { mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" },
              outputExample: {
                schemaVersion: "1.0.0",
                chain: "solana-mainnet",
                riskScore: 10,
                riskVerdict: "SAFE",
              },
            },
            [AGENT_WEB_SEARCH_PATH]: {
              body: { query: "Base mainnet x402 protocol", maxResults: 5 },
              outputExample: {
                schemaVersion: "1.0.0",
                resultCount: 5,
                results: [{ rank: 1, title: "x402 Protocol", url: "https://x402.org" }],
              },
            },
            [PDF_TO_MARKDOWN_PATH]: {
              body: { url: "https://bitcoin.org/bitcoin.pdf", maxChars: 6000 },
              outputExample: {
                schemaVersion: "1.0.0",
                estimatedPages: 9,
                wordCount: 850,
                markdown: "# Bitcoin: A Peer-to-Peer Electronic Cash System...",
              },
            },
            [LLM_CHAT_PATH]: {
              body: {
                model: "deepseek-chat",
                messages: [{ role: "user", content: "Summarize Base x402 benefits in 1 sentence." }],
              },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "llm-chat",
                provider: "deepseek",
                content: "Base x402 enables instant pay-per-call USDC micropayments with zero API keys.",
              },
            },
            [PRE_TRADE_BUNDLE_PATH]: {
              body: {
                address: config.networkMeta.usdcAddress,
                chain: config.network,
                tradeSizeUsd: 1000,
              },
              outputExample: {
                schemaVersion: "1.0.0",
                tier: "pre-trade-bundle",
                verdict: "ALLOW",
                riskScore: 15,
                priceUsd: 1.0,
                liquidityUsd: 25000000,
              },
            },
            [POLYMARKET_ARB_DETECTOR_PATH]: {
              body: {
                query: "bitcoin",
                minLiquidityUsd: 5000,
                minEdgePct: 0.2,
                limit: 15,
              },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "polymarket-arb-detector",
                opportunityCount: 2,
                topOpportunity: {
                  arbType: "CLOB_ASK_DISLOCATION",
                  grossEdgePct: 3.1,
                  netEdgePct: 2.6,
                  executableDepthUsd: 2500,
                  maxSizeHintUsd: 2500,
                },
              },
            },
            [PERP_LIQUIDATION_RADAR_PATH]: {
              body: {
                symbols: ["BTC", "ETH", "SOL", "DOGE"],
                minRiskScore: 0,
              },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "perp-liquidation-radar",
                count: 4,
                topShock: {
                  symbol: "SOL",
                  liquidationRiskScore: 78,
                  squeezeDirection: "SHORT_SQUEEZE",
                },
              },
            },
            [MEV_SLIPPAGE_SIMULATOR_PATH]: {
              body: {
                tokenAddress: config.networkMeta.usdcAddress,
                tradeSizeUsd: 25000,
                chain: "base",
                side: "buy",
                maxSlippageBps: 100,
              },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "mev-slippage-simulator",
                priceImpactBps: 48.2,
                estimatedSlippageBps: 81.2,
                mevRiskLevel: "MEDIUM",
                recommendedChunks: 1,
                executionAdvice: "USE_PRIVATE_RPC",
              },
            },
            [SMART_MONEY_PNL_PATH]: {
              body: {
                wallet: config.payTo,
                chain: "base",
              },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "smart-money-pnl",
                smartMoneyScore: 82,
                estimatedWinRatePct: 67.5,
                archetype: "SMART_MONEY",
                copyTradeSignal: "FOLLOW",
              },
            },
            [CRYPTO_CATALYST_SIGNAL_PATH]: {
              body: {
                symbol: "BTC",
                limit: 8,
              },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "crypto-catalyst-signal",
                overallBias: "BULLISH",
                count: 5,
              },
            },
            [SIGNED_COMPLIANCE_CERTIFICATE_PATH]: {
              body: {
                wallet: config.payTo,
                chain: "base",
                purpose: "TREASURY_SETTLEMENT",
              },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "signed-compliance-certificate",
                verdict: "CLEARED",
                riskScore: 0,
              },
            },
            [SIGNED_PRICE_ATTESTATION_PATH]: {
              body: {
                symbol: "BTC",
              },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "signed-price-attestation",
                symbol: "BTC",
                medianPriceUsd: 95000,
                quorumMet: true,
              },
            },
            [MCP_SECURITY_EVAL_PATH]: {
              body: {
                targetUrl: `${config.publicBaseUrl}/mcp`,
                tier: "standard",
              },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "mcp-security-eval",
                overallScore: 96,
                grade: "A+",
              },
            },
            [COMPANY_INTEL_PATH]: {
              body: { domainOrUrl: "baseguard.xyz", companyName: "BaseGuard" },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "company-intel",
                company: "BaseGuard",
                domain: "baseguard.xyz",
              },
            },
            [FULL_DUE_DILIGENCE_PATH]: {
              body: { address: config.networkMeta.usdcAddress, chain: config.network },
              outputExample: {
                schemaVersion: "1.0.0",
                service: "full-due-diligence",
                verdict: "ALLOW",
                riskScore: 15,
              },
            },
            ...Object.fromEntries(
              UTILITY_AI_SPECS.map((s) => [
                s.path,
                {
                  body: s.bazaarSampleBody ?? {},
                  outputExample: s.bazaarOutputExample,
                },
              ])
            ),
          };
          const bazaarSample = bazaarExampleByPath[normalizedPath] ?? {
            body: { address: config.networkMeta.usdcAddress, chain: config.network },
            outputExample: { schemaVersion: "1.0.0", deterministic: true },
          };
          const matchedUtilitySpec = utilityAiSpecByPath.get(normalizedPath);
          const isGetPaidRoute = paidGetPaths.has(normalizedPath);
          const bazaarMeta = bazaarMetaForPath(normalizedPath, tierPriceUsd);
          const routeTags: string[] = bazaarMeta.tags;
          const solanaFeePayer =
            process.env.X402_SOLANA_FEE_PAYER?.trim() || payAiClient.getCachedSolanaFeePayer();
          const rawV1Error = typeof b.error === "string" ? b.error.trim() : "";
          const canonicalV2Error =
            res.locals.forensicFailureReason === "MALFORMED_PAYMENT_SIGNATURE"
              ? "Invalid PAYMENT-SIGNATURE header"
              : !rawV1Error || rawV1Error === "X-PAYMENT header is required"
                ? "PAYMENT-SIGNATURE header is required"
                : rawV1Error;
          const v2ResourceUrl = String(first.resource || `${config.publicBaseUrl}${normalizedPath}`);
          const payAiAccepts =
            isPayAiMultiChainActive && first.maxAmountRequired
              ? buildPayAiMultiChainAccepts({
                  priceUsd: tierPriceUsd,
                  evmPayTo: config.payTo,
                  solanaPayTo: resolveSolanaPayTo(config.solanaPayTo),
                  resource: v2ResourceUrl,
                  maxTimeoutSeconds: 300,
                  solanaFeePayer,
                })
              : [];
          const routeCategory = normalizedPath.includes("price") || normalizedPath.includes("arb") || normalizedPath.includes("liquidity") || normalizedPath.includes("whale") || normalizedPath.includes("prediction") || normalizedPath.includes("perp") || normalizedPath.includes("polymarket")
            ? "crypto/trading"
            : normalizedPath.includes("search") || normalizedPath.includes("extract") || normalizedPath.includes("pdf") || normalizedPath.includes("ai-")
              ? "ai/utility"
              : "crypto/security";
          const bazaarBodySchema: Record<string, unknown> =
            normalizedPath === COMPANY_INTEL_PATH
              ? {
                  type: "object",
                  properties: {
                    domainOrUrl: { type: "string", description: "Company or project domain / URL" },
                    companyName: { type: "string" },
                    maxSources: { type: "integer", minimum: 1, maximum: 4 },
                  },
                  required: ["domainOrUrl"],
                }
              : { type: "object" };
          const v2PaymentRequired = {
            x402Version: 2,
            error: canonicalV2Error,
            chargeOnError: false,
            resource: {
              url: v2ResourceUrl,
              description: bazaarMeta.description,
              mimeType: String(first.mimeType || "application/json"),
              serviceName: bazaarMeta.serviceName,
              iconUrl: `${config.publicBaseUrl}/logo.png?v=3`,
              tags: routeTags,
            },
            accepts: [
              ...acceptsArr.map((a) => ({
                scheme: String(a.scheme || "exact"),
                network: config.networkMeta.caip2,
                amount: String(a.maxAmountRequired ?? ""),
                asset: String(a.asset ?? config.networkMeta.usdcAddress),
                payTo: String(a.payTo ?? config.payTo),
                maxTimeoutSeconds: Number(a.maxTimeoutSeconds ?? 60),
                resource: v2ResourceUrl,
                extra: (a.extra as Record<string, unknown>) ?? { name: "USD Coin", version: "2" },
              })),
              ...payAiAccepts,
            ],
            extensions: {
              bazaar: {
                discoverable: true,
                category: routeCategory,
                tags: routeTags,
                info: {
                  input: isGetPaidRoute
                    ? {
                        type: "http",
                        method: "GET",
                      }
                    : {
                        type: "http",
                        method: "POST",
                        bodyType: "json",
                        body: bazaarSample.body,
                      },
                  output: {
                    type: "json",
                    example: bazaarSample.outputExample,
                  },
                },
                schema: {
                  $schema: "https://json-schema.org/draft/2020-12/schema",
                  type: "object",
                  properties: {
                    input: {
                      type: "object",
                      properties: {
                        type: { type: "string", const: "http" },
                        method: { type: "string", enum: isGetPaidRoute ? ["GET"] : ["POST", "PUT", "PATCH"] },
                        ...(isGetPaidRoute
                          ? {}
                          : { bodyType: { type: "string", enum: ["json", "form-data", "text"] } }),
                        body: bazaarBodySchema,
                        queryParams: {
                          type: "object",
                          additionalProperties: { type: "string" },
                        },
                        headers: {
                          type: "object",
                          additionalProperties: { type: "string" },
                        },
                      },
                      required: ["type", "method", "bodyType", "body"],
                      additionalProperties: false,
                    },
                    output: {
                      type: "object",
                      properties: {
                        type: { type: "string" },
                        example: { type: "object" },
                      },
                      required: ["type"],
                    },
                  },
                  required: ["input"],
                },
              },
            },
          };
          const encodedV2 = Buffer.from(JSON.stringify(v2PaymentRequired)).toString("base64");
          res.setHeader("PAYMENT-REQUIRED", encodedV2);
          res.setHeader("X-PAYMENT-REQUIRED", encodedV2);
          const keylessExhausted = res.locals.keylessExhausted as KeylessQuotaResult | undefined;
          const keylessExtra = keylessExhausted
            ? buildKeylessExhaustedPayload(keylessExhausted, config.publicBaseUrl)
            : res.locals.keylessPaidOnlyHint
              ? { keylessStarterTier: buildPaidOnlyKeylessHint(config.publicBaseUrl) }
              : {};
          return originalJson({
            ...v2PaymentRequired,
            ...keylessExtra,
            howToCall: {
              method: "POST",
              url: `${config.publicBaseUrl}${normalizedPath}`,
              headers: {
                "Content-Type": "application/json",
                "PAYMENT-SIGNATURE": "<base64-x402-v2-usdc-signature>",
              },
              exampleBody: bazaarSample.body,
              priceUsd: tierPriceUsd,
              network: config.networkMeta.caip2,
              supportedNetworks: [
                config.networkMeta.caip2,
                ...payAiAccepts.map((o) => o.network),
              ],
              mcpEndpoint: `${config.publicBaseUrl}/mcp`,
            },
            alternativePaymentRails: buildAlternativePaymentRails(tierPriceUsd),
          });
        }
        const keylessExhaustedFallback = res.locals.keylessExhausted as KeylessQuotaResult | undefined;
        const keylessExtraFallback = keylessExhaustedFallback
          ? buildKeylessExhaustedPayload(keylessExhaustedFallback, config.publicBaseUrl)
          : res.locals.keylessPaidOnlyHint
            ? { keylessStarterTier: buildPaidOnlyKeylessHint(config.publicBaseUrl) }
            : {};
        return originalJson({
          ...b,
          x402Version: 2,
          error:
            typeof b.error === "string" && b.error.trim() === "X-PAYMENT header is required"
              ? "PAYMENT-SIGNATURE header is required"
              : b.error,
          chargeOnError: false,
          ...keylessExtraFallback,
          alternativePaymentRails: buildAlternativePaymentRails(tierPriceUsd),
        });
      }
      return originalJson(body);
    }) as Response["json"];

    return x402Middleware(req, res, next);
  });

  function resolvePaymentContext(req: Request, res: Response): {
    payer: string | null;
    paymentRail: "x402-usdc" | "eth-tx" | "weth-tx";
  } {
    const ethSettlement = res.locals.ethSettlement as EthPaymentSuccess | undefined;
    if (ethSettlement) {
      return { payer: ethSettlement.payer, paymentRail: ethSettlement.paymentRail };
    }
    const payAiPayment = res.locals.payAiPayment as
      | { payer: string | null; network: string; chainSlug: string; paymentRail: string }
      | undefined;
    if (payAiPayment) {
      return { payer: payAiPayment.payer, paymentRail: "x402-usdc" };
    }
    return {
      payer: extractPayerFromXPaymentHeader(req.header("X-PAYMENT")),
      paymentRail: "x402-usdc",
    };
  }

  const SOLANA_BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
  function extractSolanaTargetFromBody(body: unknown): string | null {
    if (!body || typeof body !== "object" || Array.isArray(body)) return null;
    const obj = body as Record<string, unknown>;
    const rawAddr = obj.address ?? obj.tokenAddress ?? obj.mint ?? obj.mintAddress ?? obj.wallet ?? obj.contractAddress;
    if (typeof rawAddr !== "string") return null;
    const trimmed = rawAddr.trim();
    if (!SOLANA_BASE58_RE.test(trimmed)) return null;
    const rawChain = typeof obj.chain === "string" ? obj.chain.trim().toLowerCase() : "";
    if (rawChain && rawChain !== "solana" && rawChain !== "sol" && rawChain !== "solana-mainnet") {
      return null;
    }
    return trimmed;
  }

  // ---------------------------------------------------------------------------
  // Paid Endpoint: POST /api/v1/token-risk-audit ($0.004 USDC across 10 chains)
  // ---------------------------------------------------------------------------
  app.post(PAID_ENDPOINT_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const solMint = extractSolanaTargetFromBody(req.body);
      if (solMint) {
        const { payer, paymentRail } = resolvePaymentContext(req, res);
        const solResult = await runSolanaTokenAudit(
          { mint: solMint },
          { fetchImpl: options.outboundFetch }
        );
        const mappedVerdict =
          solResult.riskVerdict === "HIGH"
            ? "HIGH_RISK"
            : solResult.riskVerdict === "MEDIUM"
              ? "CAUTION"
              : solResult.riskVerdict;
        const recommendedAction =
          mappedVerdict === "CRITICAL"
            ? "BLOCK"
            : mappedVerdict === "HIGH_RISK" || mappedVerdict === "CAUTION"
              ? "REQUIRE_MANUAL_REVIEW"
              : "ALLOW";
        const unifiedRisk = {
          score: solResult.riskScore,
          verdict: mappedVerdict,
          recommendedAction,
        };
        try {
          scoreLedger.record({
            service: "token-risk-audit",
            subject: solMint,
            chain: "solana",
            riskScore: solResult.riskScore,
            verdict: mapToLedgerVerdict(mappedVerdict),
            requestInput: { address: solMint, chain: "solana" },
          });
        } catch {
          // Non-blocking ledger write
        }
        res.status(200).json({
          schemaVersion: "1.0.0",
          deterministic: true,
          target: { address: solMint, chain: "solana", chainId: null, accountType: "SPL_MINT" },
          risk: unifiedRisk,
          solanaAudit: solResult,
          billing: { protocol: "x402", paymentRail, network: config.network, costUsd: config.priceUsd, payer },
        });
        return;
      }

      const parsed = TokenRiskAuditRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        // Returning 400 causes x402-express to skip settlement so the agent is NOT charged!
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Request body failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }

      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const targetNetwork = parsed.data.chain ?? config.network;

      const result = await auditContractRisk({
        address: parsed.data.address,
        network: targetNetwork,
        paymentNetwork: config.network,
        paymentRail,
        includeBytecodeMetrics: parsed.data.includeBytecodeMetrics,
        priceUsd: config.priceUsd,
        payer,
        inspector,
        cache,
      });

      recentFeed.push({
        address: result.target.address,
        chain: result.target.chain,
        symbol: result.tokenMetadata.symbol,
        verdict: result.risk.verdict,
        riskScore: result.risk.score,
        isUpgradeableProxy: result.securitySignals.isUpgradeableProxy,
        auditedAt: result.attestation.auditedAt,
      });

      try {
        scoreLedger.record({
          service: "token-risk-audit",
          subject: result.target.address,
          chain: result.target.chain,
          riskScore: result.risk.score,
          verdict: mapToLedgerVerdict(result.risk.verdict),
          requestInput: parsed.data,
        });
      } catch {
        // Non-blocking ledger write
      }

      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.setHeader("X-Oracle-Cache", result.billing.cacheHit ? "HIT" : "MISS");
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-2 Paid Endpoint: POST /api/v1/deep-honeypot-audit ($0.05 USDC)
  // ---------------------------------------------------------------------------
  app.post(DEEP_ENDPOINT_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const solMint = extractSolanaTargetFromBody(req.body);
      if (solMint) {
        const { payer, paymentRail } = resolvePaymentContext(req, res);
        const solResult = await runSolanaTokenAudit(
          { mint: solMint },
          { fetchImpl: options.outboundFetch }
        );
        const mappedVerdict =
          solResult.riskVerdict === "HIGH"
            ? "HIGH_RISK"
            : solResult.riskVerdict === "MEDIUM"
              ? "CAUTION"
              : solResult.riskVerdict;
        const recommendedAction =
          mappedVerdict === "CRITICAL"
            ? "BLOCK"
            : mappedVerdict === "HIGH_RISK" || mappedVerdict === "CAUTION"
              ? "REQUIRE_MANUAL_REVIEW"
              : "ALLOW";
        const unifiedRisk = {
          score: solResult.riskScore,
          verdict: mappedVerdict,
          recommendedAction,
        };
        try {
          scoreLedger.record({
            service: "deep-honeypot-audit",
            subject: solMint,
            chain: "solana",
            riskScore: solResult.riskScore,
            verdict: mapToLedgerVerdict(mappedVerdict),
            requestInput: { address: solMint, chain: "solana" },
          });
        } catch {
          // Non-blocking ledger write
        }
        res.status(200).json({
          schemaVersion: "1.0.0",
          deterministic: true,
          tier: "deep-honeypot",
          target: { address: solMint, chain: "solana", chainId: null, accountType: "SPL_MINT" },
          risk: unifiedRisk,
          honeypotAnalysis: {
            isLikelyHoneypot: solResult.authorities.freezeAuthority !== null || solResult.riskScore >= 75,
            freezeAuthorityActive: solResult.authorities.freezeAuthority !== null,
            mintAuthorityActive: solResult.authorities.mintAuthority !== null,
          },
          solanaAudit: solResult,
          billing: { protocol: "x402", paymentRail, network: config.network, costUsd: config.deepPriceUsd, payer },
        });
        return;
      }

      const parsed = TokenRiskAuditRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Request body failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }

      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const targetNetwork = parsed.data.chain ?? config.network;

      const result = await auditDeepHoneypotRisk({
        address: parsed.data.address,
        network: targetNetwork,
        paymentNetwork: config.network,
        paymentRail,
        includeBytecodeMetrics: parsed.data.includeBytecodeMetrics,
        priceUsd: config.deepPriceUsd,
        payer,
        inspector,
        cache,
      });

      recentFeed.push({
        address: result.target.address,
        chain: result.target.chain,
        symbol: result.tokenMetadata.symbol,
        verdict: result.risk.verdict,
        riskScore: result.risk.score,
        isUpgradeableProxy: result.securitySignals.isUpgradeableProxy,
        auditedAt: result.attestation.auditedAt,
      });

      try {
        scoreLedger.record({
          service: "deep-honeypot-audit",
          subject: result.target.address,
          chain: result.target.chain,
          riskScore: result.risk.score,
          verdict: mapToLedgerVerdict(result.risk.verdict),
          requestInput: parsed.data,
          baselineLiquidityUsd:
            result.consensusLayers?.liquidityTelemetry?.totalLiquidityUsd ?? null,
        });
      } catch {
        // Non-blocking ledger write
      }

      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.setHeader("X-Oracle-Cache", result.billing.cacheHit ? "HIT" : "MISS");
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-3 Paid Endpoint: POST /api/v1/batch-risk-audit ($0.08 USDC, up to 10 tokens)
  // ---------------------------------------------------------------------------
  app.post(BATCH_ENDPOINT_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = BatchRiskAuditRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Batch request body failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }

      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const targetNetwork = parsed.data.chain ?? config.network;

      const result = await auditBatchContractRisk({
        addresses: parsed.data.addresses,
        network: targetNetwork,
        paymentNetwork: config.network,
        paymentRail,
        includeBytecodeMetrics: parsed.data.includeBytecodeMetrics,
        priceUsd: config.batchPriceUsd,
        payer,
        inspector,
        cache,
      });

      for (const item of result.results) {
        recentFeed.push({
          address: item.target.address,
          chain: item.target.chain,
          symbol: item.tokenMetadata.symbol,
          verdict: item.risk.verdict,
          riskScore: item.risk.score,
          isUpgradeableProxy: item.securitySignals.isUpgradeableProxy,
          auditedAt: item.attestation.auditedAt,
        });
      }

      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.setHeader(
        "X-Oracle-Cache",
        result.summary.cacheHits === result.summary.totalAudited ? "HIT" : "PARTIAL_OR_MISS"
      );
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-4 Paid Endpoint: POST /api/v1/wallet-compliance-check ($0.02 USDC)
  // ---------------------------------------------------------------------------
  app.post(COMPLIANCE_ENDPOINT_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = TokenRiskAuditRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Compliance request body failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }

      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const targetNetwork = parsed.data.chain ?? config.network;

      const result = await auditWalletCompliance({
        address: parsed.data.address,
        network: targetNetwork,
        paymentNetwork: config.network,
        paymentRail,
        priceUsd: config.compliancePriceUsd,
        payer,
      });

      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-5 Paid Endpoint: POST /api/v1/tx-firewall ($0.02 USDC)
  // ---------------------------------------------------------------------------
  app.post(TX_FIREWALL_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = TxFirewallRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Tx Firewall request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const targetChain = parsed.data.chain ?? config.network;
      const result = await runTxFirewall({
        from: parsed.data.from,
        to: parsed.data.to,
        data: parsed.data.data,
        valueWei: parsed.data.valueWei,
        network: targetChain,
        paymentNetwork: config.network,
        priceUsd: "$0.02",
        payer,
        paymentRail,
        rpcUrl: targetChain === config.network ? config.rpcUrl : undefined,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-6 Paid Endpoint: POST /api/v1/launch-radar ($0.05 USDC)
  // ---------------------------------------------------------------------------
  app.post(LAUNCH_RADAR_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = LaunchRadarRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Launch Radar request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runLaunchRadar({
        limit: parsed.data.limit,
        minLiquidityUsd: parsed.data.minLiquidityUsd,
        chain: parsed.data.chain,
        paymentNetwork: config.network,
        priceUsd: "$0.05",
        payer,
        paymentRail,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-7 Paid Endpoint: POST /api/v1/x402-trust-check ($0.01 USDC)
  // ---------------------------------------------------------------------------
  app.post(X402_TRUST_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = X402TrustCheckRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "x402 Trust Check request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      try {
        await assertSafePublicUrlWithDns(parsed.data.url, options.dnsLookup);
      } catch (ssrfErr) {
        res.status(400).json({
          error: "UNSAFE_URL",
          message: ssrfErr instanceof Error ? ssrfErr.message : "Blocked target URL; payment was not settled.",
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      try {
        const result = await runX402TrustCheck({
          url: parsed.data.url,
          method: parsed.data.method,
          paymentNetwork: config.network,
          priceUsd: "$0.01",
          payer,
          paymentRail,
          dnsLookup: options.dnsLookup,
          fetchImpl: options.outboundFetch,
        });
        res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
        res.status(200).json(result);
      } catch (innerErr) {
        if (innerErr instanceof SsrfBlockedError) {
          res.status(400).json({
            error: "UNSAFE_URL",
            message: innerErr.message,
          });
          return;
        }
        throw innerErr;
      }
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-8 Paid Endpoint: POST /api/v1/clean-extract ($0.01 USDC)
  // ---------------------------------------------------------------------------
  app.post(CLEAN_EXTRACT_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = CleanExtractRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Clean Extract request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      try {
        await assertSafePublicUrlWithDns(parsed.data.url, options.dnsLookup);
      } catch (ssrfErr) {
        res.status(400).json({
          error: "UNSAFE_URL",
          message: ssrfErr instanceof Error ? ssrfErr.message : "Blocked target URL; payment was not settled.",
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      try {
        const result = await runCleanExtract({
          url: parsed.data.url,
          maxChars: parsed.data.maxChars,
          paymentNetwork: config.network,
          priceUsd: "$0.01",
          payer,
          paymentRail,
          dnsLookup: options.dnsLookup,
          fetchImpl: options.outboundFetch,
        });
        res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
        res.status(200).json(result);
      } catch (innerErr) {
        if (innerErr instanceof SsrfBlockedError) {
          res.status(400).json({
            error: "UNSAFE_URL",
            message: innerErr.message,
          });
          return;
        }
        throw innerErr;
      }
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-9 Paid Endpoint: POST /api/v1/wallet-alpha-profile ($0.03 USDC)
  // ---------------------------------------------------------------------------
  app.post(WALLET_ALPHA_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const solWallet = extractSolanaTargetFromBody(req.body);
      if (solWallet) {
        const { payer, paymentRail } = resolvePaymentContext(req, res);
        const result = await runWalletAlphaProfile({
          address: solWallet,
          network: "solana",
          paymentNetwork: config.network,
          priceUsd: config.walletAlphaPriceUsd,
          payer,
          paymentRail,
          fetchImpl: options.outboundFetch,
        });
        res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
        res.status(200).json(result);
        return;
      }

      const parsed = TokenRiskAuditRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Wallet Alpha Profile request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const targetChain = parsed.data.chain ?? config.network;
      const result = await runWalletAlphaProfile({
        address: parsed.data.address,
        network: targetChain,
        paymentNetwork: config.network,
        priceUsd: "$0.03",
        payer,
        paymentRail,
        rpcUrl: targetChain === config.network ? config.rpcUrl : undefined,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-10 Paid Endpoint: POST /api/v1/quick-vet ($0.003 USDC)
  // ---------------------------------------------------------------------------
  app.post(QUICK_VET_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const solMint = extractSolanaTargetFromBody(req.body);
      if (solMint) {
        const { payer, paymentRail } = resolvePaymentContext(req, res);
        const solResult = await runSolanaTokenAudit(
          { mint: solMint },
          { fetchImpl: options.outboundFetch }
        );
        const mappedVerdict =
          solResult.riskVerdict === "HIGH"
            ? "HIGH_RISK"
            : solResult.riskVerdict === "MEDIUM"
              ? "CAUTION"
              : solResult.riskVerdict;
        const recommendedAction =
          mappedVerdict === "CRITICAL"
            ? "BLOCK"
            : mappedVerdict === "HIGH_RISK" || mappedVerdict === "CAUTION"
              ? "REQUIRE_MANUAL_REVIEW"
              : "ALLOW";
        res.status(200).json({
          schemaVersion: "1.0.0",
          deterministic: true,
          tier: "quick-vet",
          target: { address: solMint, chain: "solana", chainId: null, accountType: "SPL_MINT" },
          risk: {
            score: solResult.riskScore,
            verdict: mappedVerdict,
            recommendedAction,
          },
          signals: {
            mintAuthorityActive: solResult.authorities.mintAuthority !== null,
            freezeAuthorityActive: solResult.authorities.freezeAuthority !== null,
            flags: solResult.flags,
          },
          solanaAudit: solResult,
          billing: { protocol: "x402", paymentRail, network: config.network, costUsd: "$0.003", payer },
        });
        return;
      }

      const parsed = TokenRiskAuditRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Quick-Vet request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const targetChain = parsed.data.chain ?? config.network;
      const result = await runQuickVet({
        address: parsed.data.address,
        network: targetChain,
        paymentNetwork: config.network,
        priceUsd: "$0.003",
        payer,
        paymentRail,
        rpcUrl: targetChain === config.network ? config.rpcUrl : undefined,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-11 Paid Endpoint: POST /api/v1/base-gas-oracle ($0.002 USDC)
  // ---------------------------------------------------------------------------
  app.post(BASE_GAS_ORACLE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = BaseGasOracleRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Base Gas Oracle request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const targetChain = parsed.data.chain ?? config.network;
      const result = await runBaseGasOracle({
        network: targetChain,
        paymentNetwork: config.network,
        priceUsd: "$0.002",
        payer,
        paymentRail,
        rpcUrl: targetChain === config.network ? config.rpcUrl : undefined,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-12 Paid Endpoint: POST /api/v1/url-phishing-check ($0.005 USDC)
  // ---------------------------------------------------------------------------
  app.post(URL_PHISHING_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = UrlPhishingRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "URL Phishing Check request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      try {
        const result = await runUrlPhishingCheck({
          url: parsed.data.url,
          paymentNetwork: config.network,
          priceUsd: "$0.005",
          payer,
          paymentRail,
        });
        res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
        res.status(200).json(result);
      } catch (innerErr) {
        if (innerErr instanceof SsrfBlockedError) {
          res.status(400).json({
            error: "UNSAFE_URL",
            message: innerErr.message,
          });
          return;
        }
        throw innerErr;
      }
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-13 Paid Endpoint: POST /api/v1/live-token-price ($0.002 USDC)
  // ---------------------------------------------------------------------------
  app.post(LIVE_TOKEN_PRICE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = TokenRiskAuditRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Live Token Price request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runLiveTokenPrice({
        address: parsed.data.address,
        network: parsed.data.chain ?? config.network,
        paymentNetwork: config.network,
        priceUsd: "$0.002",
        payer,
        paymentRail,
        rpcUrl: parsed.data.chain === config.network ? config.rpcUrl : undefined,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-14 Paid Endpoint: POST /api/v1/prediction-market-odds ($0.003 USDC)
  // ---------------------------------------------------------------------------
  app.post(PREDICTION_ODDS_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = PredictionOddsRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Prediction Market Odds request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runPredictionMarketOdds({
        query: parsed.data.query,
        limit: parsed.data.limit,
        paymentNetwork: config.network,
        priceUsd: "$0.003",
        payer,
        paymentRail,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-15 Paid Endpoint: POST /api/v1/basename-resolve ($0.001 USDC)
  // ---------------------------------------------------------------------------
  app.post(BASENAME_RESOLVE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = BasenameResolveRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Basename Resolve request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runBasenameResolve({
        query: parsed.data.query,
        paymentNetwork: config.network,
        priceUsd: "$0.001",
        payer,
        paymentRail,
        rpcUrl: config.network === "base" ? config.rpcUrl : undefined,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-16 Paid Endpoint: POST /api/v1/dex-liquidity-quote ($0.002 USDC)
  // ---------------------------------------------------------------------------
  app.post(DEX_LIQUIDITY_QUOTE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = DexLiquidityQuoteRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "DEX Liquidity Quote request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runDexLiquidityQuote({
        tokenAddress: parsed.data.tokenAddress,
        tradeSizeUsd: parsed.data.tradeSizeUsd,
        network: parsed.data.chain,
        paymentNetwork: config.network,
        priceUsd: "$0.002",
        payer,
        paymentRail,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-17 Paid Endpoint: POST /api/v1/whale-flow-signal ($0.003 USDC)
  // ---------------------------------------------------------------------------
  app.post(WHALE_FLOW_SIGNAL_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = WhaleFlowSignalRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Whale Flow Signal request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runWhaleFlowSignal({
        tokenAddress: parsed.data.tokenAddress,
        network: parsed.data.chain,
        paymentNetwork: config.network,
        priceUsd: "$0.003",
        payer,
        paymentRail,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-18 Paid Endpoint: POST /api/v1/arb-spread-scanner ($0.003 USDC)
  // ---------------------------------------------------------------------------
  app.post(ARB_SPREAD_SCANNER_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = ArbSpreadScannerRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Arb Spread Scanner request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runArbSpreadScanner({
        tokenAddress: parsed.data.tokenAddress,
        tradeSizeUsd: parsed.data.tradeSizeUsd,
        network: parsed.data.chain,
        paymentNetwork: config.network,
        priceUsd: config.arbSpreadScannerPriceUsd,
        arbExecutorAddress: config.arbExecutorAddress,
        arbProtocolFeeBps: config.arbProtocolFeeBps,
        payer,
        paymentRail,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-19 Paid Endpoint: POST /api/v1/web-extract-md ($0.002 USDC)
  // ---------------------------------------------------------------------------
  app.post(WEB_EXTRACT_MD_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = WebExtractMdRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Web Extract Markdown request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      try {
        await assertSafePublicUrlWithDns(parsed.data.url, options.dnsLookup);
      } catch (ssrfErr) {
        res.status(400).json({
          error: "UNSAFE_URL",
          message: ssrfErr instanceof Error ? ssrfErr.message : "Blocked target URL; payment was not settled.",
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      try {
        const result = await runWebExtractMarkdown({
          url: parsed.data.url,
          maxChars: parsed.data.maxChars,
          includeLinks: parsed.data.includeLinks,
          paymentNetwork: config.network,
          priceUsd: "$0.002",
          payer,
          paymentRail,
          dnsLookup: options.dnsLookup,
          fetchImpl: options.outboundFetch,
        });
        res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
        res.status(200).json(result);
      } catch (innerErr) {
        if (innerErr instanceof SsrfBlockedError) {
          res.status(400).json({ error: "UNSAFE_URL", message: innerErr.message });
          return;
        }
        throw innerErr;
      }
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-20 Paid Endpoint: POST /api/v1/base-rpc-read ($0.001 USDC)
  // ---------------------------------------------------------------------------
  app.post(BASE_RPC_READ_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = BaseRpcReadRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Base RPC Read request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runBaseRpcRead({
        method: parsed.data.method,
        rpcParams: parsed.data.params,
        network: parsed.data.chain,
        paymentNetwork: config.network,
        priceUsd: "$0.001",
        payer,
        paymentRail,
        rpcUrl: parsed.data.chain === config.network ? config.rpcUrl : undefined,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-21 Paid Endpoint: POST /api/v1/defi-yield-radar ($0.004 USDC)
  // ---------------------------------------------------------------------------
  app.post(DEFI_YIELD_RADAR_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = DefiYieldRadarRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "DeFi Yield Radar request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runDefiYieldRadar({
        chain: parsed.data.chain,
        minTvlUsd: parsed.data.minTvlUsd,
        stablecoinOnly: parsed.data.stablecoinOnly,
        limit: parsed.data.limit,
        paymentNetwork: config.network,
        priceUsd: "$0.004",
        payer,
        paymentRail,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-22 Paid Endpoint: POST /api/v1/arb-simulate ($0.001 USDC)
  // ---------------------------------------------------------------------------
  app.post(ARB_SIMULATE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = ArbSimulateRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Arb Simulate request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runArbSimulate({
        loanToken: parsed.data.loanToken,
        midToken: parsed.data.midToken,
        flashLoanAmountWei: parsed.data.flashLoanAmountWei,
        minMidOutWei: parsed.data.minMidOutWei,
        router1: parsed.data.router1,
        calldata1: parsed.data.calldata1 as `0x${string}`,
        router2: parsed.data.router2,
        calldata2: parsed.data.calldata2 as `0x${string}`,
        minProfitWei: parsed.data.minProfitWei,
        maxBlock: parsed.data.maxBlock,
        recipient: parsed.data.recipient,
        from: parsed.data.from,
        network: parsed.data.chain,
        paymentNetwork: config.network,
        priceUsd: "$0.001",
        arbExecutorAddress: config.arbExecutorAddress,
        arbProtocolFeeBps: config.arbProtocolFeeBps,
        payer,
        paymentRail,
        rpcUrl: parsed.data.chain === config.network ? config.rpcUrl : undefined,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(result.billing.latencyMs));
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-23 Paid Endpoint: POST /api/v1/solana-token-audit ($0.004 USDC)
  // ---------------------------------------------------------------------------
  app.post(SOLANA_TOKEN_AUDIT_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = SolanaTokenAuditRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Solana Token Audit request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runSolanaTokenAudit(parsed.data);
      try {
        scoreLedger.record({
          service: "solana-token-audit",
          subject: result.mint,
          chain: "solana",
          riskScore: result.riskScore,
          verdict: mapToLedgerVerdict(result.riskVerdict),
          requestInput: parsed.data,
        });
      } catch {
        // Non-blocking ledger write
      }
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Solana RPC audit unavailable";
      if (msg === "NOT_A_SOLANA_SPL_MINT") {
        res.status(400).json({ error: msg, message: "Address is not a valid Solana SPL mint account." });
        return;
      }
      next(new UpstreamDataUnavailableError("solana-token-audit", msg, 15));
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-24 Paid Endpoint: POST /api/v1/agent-web-search ($0.003 USDC)
  // ---------------------------------------------------------------------------
  app.post(AGENT_WEB_SEARCH_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = AgentWebSearchRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Agent Web Search request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runAgentWebSearch(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Search upstream unavailable";
      next(new UpstreamDataUnavailableError("agent-web-search", msg, 15));
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-25 Paid Endpoint: POST /api/v1/pdf-to-markdown ($0.003 USDC)
  // ---------------------------------------------------------------------------
  app.post(PDF_TO_MARKDOWN_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = PdfToMarkdownRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "PDF-to-Markdown request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runPdfToMarkdown(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "PDF extraction failed";
      if (/SSRF|PRIVATE|NOT_A_VALID_PDF|PDF_TOO_LARGE/i.test(msg)) {
        res.status(400).json({ error: "INVALID_PDF_TARGET", message: msg });
        return;
      }
      next(new UpstreamDataUnavailableError("pdf-to-markdown", msg, 15));
    }
  });

  // ---------------------------------------------------------------------------
  // Tier-26 Paid Endpoint: POST /api/v1/llm-chat ($0.003 USDC)
  // ---------------------------------------------------------------------------
  app.post(LLM_CHAT_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = LlmChatRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "LLM Chat request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runLlmChat(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "LLM upstream unavailable";
      next(new UpstreamDataUnavailableError("llm-chat", msg, 15));
    }
  });

  // ---------------------------------------------------------------------------
  // High-Frequency Utility, Crypto & AI NLP Suite (17 Paid x402 Endpoints)
  // Beat api-xpay.com: $0.001 utilities (<2ms), $0.003 AI NLP (DeepSeek+fallback)
  // ---------------------------------------------------------------------------
  app.get(PING_PATH, (_req: Request, res: Response) => {
    const t0 = Date.now();
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({
      schemaVersion: "1.0.0",
      service: "ping",
      ok: true,
      pong: true,
      network: config.networkMeta.caip2,
      payTo: config.payTo,
      timestamp: new Date().toISOString(),
    });
  });

  app.get(UUID_PATH, (req: Request, res: Response) => {
    const t0 = Date.now();
    const rawCount = Number(req.query.count ?? 1);
    const count = Number.isFinite(rawCount) ? Math.min(25, Math.max(1, Math.floor(rawCount))) : 1;
    const uuids = Array.from({ length: count }, () => crypto.randomUUID());
    const sortableId = `${Date.now().toString(36)}-${crypto.randomBytes(8).toString("hex")}`;
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({ schemaVersion: "1.0.0", service: "uuid", uuid: uuids[0], uuids, count, sortableId });
  });

  app.get(RANDOM_PATH, (req: Request, res: Response) => {
    const t0 = Date.now();
    const min = Number.isFinite(Number(req.query.min)) ? Math.floor(Number(req.query.min)) : 0;
    const maxRaw = Number.isFinite(Number(req.query.max)) ? Math.floor(Number(req.query.max)) : 1_000_000;
    const max = maxRaw > min ? Math.min(maxRaw, min + 2_000_000_000) : min + 1_000_000;
    const byteCount = Number.isFinite(Number(req.query.bytes))
      ? Math.min(256, Math.max(4, Math.floor(Number(req.query.bytes))))
      : 32;
    const buf = crypto.randomBytes(byteCount);
    const integer = crypto.randomInt(min, max + 1);
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({
      schemaVersion: "1.0.0",
      service: "random",
      integer,
      min,
      max,
      bytes: byteCount,
      hex: "0x" + buf.toString("hex"),
      base64: buf.toString("base64"),
      sha256: "0x" + crypto.createHash("sha256").update(buf).digest("hex"),
    });
  });

  app.get(TIME_PATH, (_req: Request, res: Response) => {
    const t0 = Date.now();
    const now = new Date();
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({
      schemaVersion: "1.0.0",
      service: "time",
      iso: now.toISOString(),
      utc: now.toUTCString(),
      unixSeconds: Math.floor(now.getTime() / 1000),
      unixMs: now.getTime(),
      dayOfWeek: now.getUTCDay(),
    });
  });

  app.get(IP_PATH, (req: Request, res: Response) => {
    const t0 = Date.now();
    const ip = resolveTrustedClientIp(req);
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({
      schemaVersion: "1.0.0",
      service: "ip",
      ip,
      country: req.header("cf-ipcountry") || null,
      userAgent: req.header("user-agent") || null,
      timestamp: new Date().toISOString(),
    });
  });

  app.post(ECHO_PATH, (req: Request, res: Response) => {
    const t0 = Date.now();
    const serialized = JSON.stringify(req.body ?? {});
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({
      schemaVersion: "1.0.0",
      service: "echo",
      echo: req.body ?? {},
      byteLength: Buffer.byteLength(serialized, "utf8"),
      sha256: "0x" + crypto.createHash("sha256").update(serialized).digest("hex"),
      timestamp: new Date().toISOString(),
    });
  });

  app.post(HASH_PATH, (req: Request, res: Response) => {
    const t0 = Date.now();
    const parsed = HashRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
      return;
    }
    const result = runCryptoHash(parsed.data.text, parsed.data.encoding);
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({ schemaVersion: "1.0.0", service: "hash", ...result });
  });

  app.post(KECCAK_PATH, (req: Request, res: Response) => {
    const t0 = Date.now();
    const parsed = HashRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
      return;
    }
    const result = runKeccakHash(parsed.data.text, parsed.data.encoding);
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({ schemaVersion: "1.0.0", service: "keccak", ...result });
  });

  app.post(BASE64_PATH, (req: Request, res: Response) => {
    const t0 = Date.now();
    const parsed = Base64RequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
      return;
    }
    const result = runBase64Codec(parsed.data.text, parsed.data.mode, parsed.data.urlSafe);
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({ schemaVersion: "1.0.0", service: "base64", ...result });
  });

  app.post(SLUG_PATH, (req: Request, res: Response) => {
    const t0 = Date.now();
    const parsed = SlugRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
      return;
    }
    const result = runSlugify(parsed.data.text, parsed.data.separator, parsed.data.maxLength);
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({ schemaVersion: "1.0.0", service: "slug", ...result });
  });

  app.post(WORDCOUNT_PATH, (req: Request, res: Response) => {
    const t0 = Date.now();
    const parsed = WordcountRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
      return;
    }
    const result = runWordcount(parsed.data.text);
    res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
    res.status(200).json({ schemaVersion: "1.0.0", service: "wordcount", ...result });
  });

  app.post(AI_SUMMARIZE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = AiSummarizeRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runAiSummarize(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "ai-summarize", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("ai-summarize", err instanceof Error ? err.message : "AI upstream unavailable", 15));
    }
  });

  app.post(AI_REWRITE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = AiRewriteRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runAiRewrite(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "ai-rewrite", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("ai-rewrite", err instanceof Error ? err.message : "AI upstream unavailable", 15));
    }
  });

  app.post(AI_SENTIMENT_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = AiSentimentRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runAiSentiment(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "ai-sentiment", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("ai-sentiment", err instanceof Error ? err.message : "AI upstream unavailable", 15));
    }
  });

  app.post(AI_KEYWORDS_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = AiKeywordsRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runAiKeywords(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "ai-keywords", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("ai-keywords", err instanceof Error ? err.message : "AI upstream unavailable", 15));
    }
  });

  app.post(AI_CLASSIFY_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = AiClassifyRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runAiClassify(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "ai-classify", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("ai-classify", err instanceof Error ? err.message : "AI upstream unavailable", 15));
    }
  });

  app.post(AI_OUTLINE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = AiOutlineRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runAiOutline(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "ai-outline", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("ai-outline", err instanceof Error ? err.message : "AI upstream unavailable", 15));
    }
  });

  app.post(AI_IMAGE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = AiImageRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runAiImage(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "ai-image", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("ai-image", err instanceof Error ? err.message : "Image generation unavailable", 15));
    }
  });

  app.post(SOLANA_RPC_READ_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = SolanaRpcReadRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runSolanaRpcRead(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "solana-rpc-read", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("solana-rpc-read", err instanceof Error ? err.message : "Solana RPC unavailable", 10));
    }
  });

  app.post(SOLANA_NEWPAIRS_ALPHA_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = SolanaNewpairsAlphaRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runSolanaNewpairsAlpha(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "solana-newpairs-alpha", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("solana-newpairs-alpha", err instanceof Error ? err.message : "Solana alpha feed unavailable", 15));
    }
  });

  // ---------------------------------------------------------------------------
  // Multi-Exchange CEX & Perp Trading Suite (BTC, ETH, SOL, DOGE, XRP, BNB...)
  // ---------------------------------------------------------------------------
  app.post(CEX_ARB_SCANNER_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = CexArbScannerRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runCexArbScanner(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "cex-arb-scanner", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("cex-arb-scanner", err instanceof Error ? err.message : "CEX quote feed unavailable", 10));
    }
  });

  app.post(PERP_FUNDING_RADAR_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = PerpFundingRadarRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runPerpFundingRadar(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "perp-funding-radar", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("perp-funding-radar", err instanceof Error ? err.message : "Perp funding feed unavailable", 15));
    }
  });

  app.post(MARKET_TECHNICAL_SIGNALS_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = MarketTechnicalSignalsRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runMarketTechnicalSignals(parsed.data);
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "market-technical-signals", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("market-technical-signals", err instanceof Error ? err.message : "OHLCV technical feed unavailable", 15));
    }
  });

  app.post(CRYPTO_MACRO_PULSE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = CryptoMacroPulseRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: "INVALID_REQUEST_BODY", issues: parsed.error.issues });
        return;
      }
      const result = await runCryptoMacroPulse();
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json({ schemaVersion: "1.0.0", service: "crypto-macro-pulse", ...result });
    } catch (err) {
      next(new UpstreamDataUnavailableError("crypto-macro-pulse", err instanceof Error ? err.message : "Macro crypto feed unavailable", 15));
    }
  });

  // ---------------------------------------------------------------------------
  // Atomic Pre-Trade Safety & Market Bundle: POST /api/v1/pre-trade-bundle ($0.006 USDC)
  // ---------------------------------------------------------------------------
  app.post(PRE_TRADE_BUNDLE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = PreTradeBundleRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Pre-Trade Bundle request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const ethSettlement = res.locals.ethSettlement as
        | { payer?: string; paymentRail?: "x402-usdc" | "eth-tx" | "weth-tx" }
        | undefined;
      const payer =
        ethSettlement?.payer ??
        extractPayerFromXPaymentHeader(req.header("X-PAYMENT")) ??
        extractPayerFromXPaymentHeader(req.header("PAYMENT-SIGNATURE"));
      const paymentRail: "x402-usdc" | "eth-tx" | "weth-tx" = ethSettlement?.paymentRail ?? "x402-usdc";

      const result = await runPreTradeBundle({
        address: parsed.data.address,
        chain: parsed.data.chain,
        symbol: parsed.data.symbol,
        tradeSizeUsd: parsed.data.tradeSizeUsd,
        defaultBaseNetwork: config.network,
        paymentNetwork: config.network,
        payer,
        paymentRail,
        rpcUrl: config.rpcUrl,
        inspector,
        cache,
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.status(200).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Pre-trade bundle execution failed";
      if (msg.startsWith("INVALID_")) {
        res.status(400).json({ error: msg.split(":")[0], message: msg });
        return;
      }
      next(new UpstreamDataUnavailableError("pre-trade-bundle", msg, 15));
    }
  });

  // ---------------------------------------------------------------------------
  // P1 Alpha #1: POST /api/v1/polymarket-arb-detector ($0.01 USDC)
  // ---------------------------------------------------------------------------
  app.post(POLYMARKET_ARB_DETECTOR_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = PolymarketArbDetectorRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Polymarket Arb Detector request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runPolymarketArbDetector(parsed.data, {
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.setHeader("X-Oracle-Cache", result.cacheHit ? "HIT" : "MISS");
      res.status(200).json(result);
    } catch (err) {
      if (err instanceof UpstreamDataUnavailableError) {
        next(err);
        return;
      }
      next(
        new UpstreamDataUnavailableError(
          "polymarket-arb-detector",
          err instanceof Error ? err.message : "Polymarket Gamma API unavailable",
          15
        )
      );
    }
  });

  // ---------------------------------------------------------------------------
  // P1 Alpha #2: POST /api/v1/perp-liquidation-radar ($0.008 USDC)
  // ---------------------------------------------------------------------------
  app.post(PERP_LIQUIDATION_RADAR_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = PerpLiquidationRadarRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Perp Liquidation Radar request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runPerpLiquidationRadar(parsed.data, {
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.setHeader("X-Oracle-Cache", result.cacheHit ? "HIT" : "MISS");
      res.status(200).json(result);
    } catch (err) {
      if (err instanceof UpstreamDataUnavailableError) {
        next(err);
        return;
      }
      next(
        new UpstreamDataUnavailableError(
          "perp-liquidation-radar",
          err instanceof Error ? err.message : "Perp liquidation feed unavailable",
          15
        )
      );
    }
  });

  // ---------------------------------------------------------------------------
  // P2 Alpha #1: POST /api/v1/mev-slippage-simulator ($0.008 USDC)
  // ---------------------------------------------------------------------------
  app.post(MEV_SLIPPAGE_SIMULATOR_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = MevSlippageSimulatorRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "MEV Slippage Simulator request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runMevSlippageSimulator(parsed.data, {
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.setHeader("X-Oracle-Cache", result.cacheHit ? "HIT" : "MISS");
      res.status(200).json(result);
    } catch (err) {
      if (err instanceof UpstreamDataUnavailableError) {
        next(err);
        return;
      }
      next(
        new UpstreamDataUnavailableError(
          "mev-slippage-simulator",
          "DEX pool liquidity feed temporarily unavailable",
          15
        )
      );
    }
  });

  // ---------------------------------------------------------------------------
  // P2 Alpha #2: POST /api/v1/smart-money-pnl ($0.015 USDC)
  // ---------------------------------------------------------------------------
  app.post(SMART_MONEY_PNL_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = SmartMoneyPnlRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Smart-Money PnL request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runSmartMoneyPnl(parsed.data, {
        fetchImpl: options.outboundFetch,
        baseRpcUrl: config.rpcUrl,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.setHeader("X-Oracle-Cache", result.cacheHit ? "HIT" : "MISS");
      res.status(200).json(result);
    } catch (err) {
      if (err instanceof UpstreamDataUnavailableError) {
        next(err);
        return;
      }
      next(
        new UpstreamDataUnavailableError(
          "smart-money-pnl",
          "Chain RPC telemetry temporarily unavailable",
          15
        )
      );
    }
  });

  // ---------------------------------------------------------------------------
  // P2 Alpha #3: POST /api/v1/crypto-catalyst-signal ($0.008 USDC)
  // ---------------------------------------------------------------------------
  app.post(CRYPTO_CATALYST_SIGNAL_PATH, async (req: Request, res: Response, next: NextFunction) => {
    const t0 = Date.now();
    try {
      const parsed = CryptoCatalystSignalRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Crypto Catalyst Signal request failed schema validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runCryptoCatalystSignal(parsed.data, {
        fetchImpl: options.outboundFetch,
      });
      res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
      res.setHeader("X-Oracle-Cache", result.cacheHit ? "HIT" : "MISS");
      res.status(200).json(result);
    } catch (err) {
      if (err instanceof UpstreamDataUnavailableError) {
        next(err);
        return;
      }
      next(
        new UpstreamDataUnavailableError(
          "crypto-catalyst-signal",
          "Crypto catalyst news feeds temporarily unavailable",
          30
        )
      );
    }
  });

  // ---------------------------------------------------------------------------
  // P2 Institutional #4: POST /api/v1/signed-compliance-certificate ($0.05 USDC)
  // Pure canonical RFC 8785 JCS + Ed25519 certificate (never mutated with _agentRetention)
  // ---------------------------------------------------------------------------
  app.post(
    SIGNED_COMPLIANCE_CERTIFICATE_PATH,
    async (req: Request, res: Response, next: NextFunction) => {
      const t0 = Date.now();
      try {
        const parsed = SignedComplianceCertificateRequestSchema.safeParse(req.body ?? {});
        if (!parsed.success) {
          res.status(400).json({
            error: "INVALID_REQUEST_BODY",
            message:
              "Signed Compliance Certificate request failed schema validation; payment was not settled.",
            issues: parsed.error.issues,
          });
          return;
        }
        const result = await runSignedComplianceCertificate(parsed.data, {
          attestationSigner,
          payTo: config.payTo,
          publicBaseUrl: config.publicBaseUrl,
          network: config.network,
          erc8004AgentId: config.erc8004AgentId,
          erc8004RegistryAddress: config.erc8004RegistryAddress,
          inspector,
          baseRpcUrl: config.rpcUrl,
          fetchImpl: options.outboundFetch,
        });
        res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
        res.setHeader("X-Attestation-Signature", result.ed25519Attestation.signature);
        res.setHeader("X-Attestation-Key-Id", result.ed25519Attestation.keyId);
        res.setHeader("X-Attestation-Payload-Hash", result.ed25519Attestation.payloadHash);
        res.status(200).json(result);
      } catch (err) {
        if (err instanceof UpstreamDataUnavailableError) {
          next(err);
          return;
        }
        next(
          new UpstreamDataUnavailableError(
            "signed-compliance-certificate",
            "Institutional compliance screening temporarily unavailable",
            15
          )
        );
      }
    }
  );

  // ---------------------------------------------------------------------------
  // P2 Institutional #5: POST /api/v1/signed-price-attestation ($0.05 USDC)
  // Pure canonical RFC 8785 JCS + Ed25519 quorum oracle proof (never mutated with _agentRetention)
  // ---------------------------------------------------------------------------
  app.post(
    SIGNED_PRICE_ATTESTATION_PATH,
    async (req: Request, res: Response, next: NextFunction) => {
      const t0 = Date.now();
      try {
        const parsed = SignedPriceAttestationRequestSchema.safeParse(req.body ?? {});
        if (!parsed.success) {
          res.status(400).json({
            error: "INVALID_REQUEST_BODY",
            message:
              "Signed Price Attestation request failed schema validation; payment was not settled.",
            issues: parsed.error.issues,
          });
          return;
        }
        const result = await runSignedPriceAttestation(parsed.data, {
          attestationSigner,
          payTo: config.payTo,
          publicBaseUrl: config.publicBaseUrl,
          erc8004AgentId: config.erc8004AgentId,
          erc8004RegistryAddress: config.erc8004RegistryAddress,
          fetchImpl: options.outboundFetch,
        });
        res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
        res.setHeader("X-Attestation-Signature", result.ed25519Attestation.signature);
        res.setHeader("X-Attestation-Key-Id", result.ed25519Attestation.keyId);
        res.setHeader("X-Attestation-Payload-Hash", result.ed25519Attestation.payloadHash);
        res.status(200).json(result);
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Oracle price quorum unavailable";
        if (msg.startsWith("INVALID_")) {
          res.status(400).json({ error: msg.split(":")[0], message: msg });
          return;
        }
        if (err instanceof UpstreamDataUnavailableError) {
          next(err);
          return;
        }
        next(new UpstreamDataUnavailableError("signed-price-attestation", msg, 15));
      }
    }
  );

  // ---------------------------------------------------------------------------
  // Self-Serve Automated MCP & x402 Security Evaluator: POST /api/v1/mcp-security-eval ($0.25 USDC)
  // ---------------------------------------------------------------------------
  app.post(
    MCP_SECURITY_EVAL_PATH,
    async (req: Request, res: Response, next: NextFunction) => {
      const t0 = Date.now();
      try {
        const parsed = McpEvalRequestSchema.safeParse(req.body ?? {});
        if (!parsed.success) {
          res.status(400).json({
            error: "INVALID_REQUEST_BODY",
            message: "MCP Security Eval request failed schema validation; payment was not settled.",
            charged: false,
            chargeOnError: false,
            chargeReason: "Schema validation failed ($0 charged).",
            issues: parsed.error.issues,
          });
          return;
        }

        try {
          await assertSafePublicUrlWithDns(parsed.data.targetUrl, options.dnsLookup);
        } catch (err) {
          const msg = err instanceof Error ? err.message : "Target URL blocked by SSRF protection";
          res.status(400).json({
            error: "SSRF_BLOCKED",
            message: `${msg}; payment was not settled.`,
            charged: false,
            chargeOnError: false,
            chargeReason: "SSRF protection rejected private/disallowed target ($0 charged).",
          });
          return;
        }

        const result = await runMcpSecurityEval(parsed.data, {
          attestationSigner,
          payTo: config.payTo,
          publicBaseUrl: config.publicBaseUrl,
          endpointPath: MCP_SECURITY_EVAL_PATH,
          fetchImpl: options.outboundFetch,
          dnsLookup: options.dnsLookup,
        });

        try {
          const ledgerVerdict: ScoreLedgerVerdict =
            result.overallScore >= 80 ? "PASS" : result.overallScore >= 60 ? "WARN" : "FAIL";
          scoreLedger.record({
            service: "mcp-security-eval",
            subject: result.targetUrl,
            chain: "mcp",
            riskScore: Math.max(0, Math.min(100, 100 - result.overallScore)),
            verdict: ledgerVerdict,
            requestInput: parsed.data,
          });
        } catch {
          // Non-blocking ledger write
        }

        res.setHeader("X-Oracle-Latency-Ms", String(Date.now() - t0));
        res.setHeader("X-Attestation-Signature", result.ed25519Attestation.signature);
        res.setHeader("X-Attestation-Key-Id", result.ed25519Attestation.keyId);
        res.setHeader("X-Attestation-Payload-Hash", result.ed25519Attestation.payloadHash);
        res.status(200).json(result);
      } catch (err) {
        if (err instanceof SsrfBlockedError) {
          res.status(400).json({
            error: "SSRF_BLOCKED",
            message: `${err.message}; payment was not settled.`,
            charged: false,
            chargeOnError: false,
            chargeReason: "SSRF protection rejected target ($0 charged).",
          });
          return;
        }
        next(
          new UpstreamDataUnavailableError(
            "mcp-security-eval",
            err instanceof Error ? err.message : "MCP security evaluation failed",
            15
          )
        );
      }
    }
  );

  // ---------------------------------------------------------------------------
  // Competitor-Grade High-Demand x402 Endpoints (OpenAI, Action Gate, GET Inspect, 10-Chain RPC)
  // ---------------------------------------------------------------------------
  app.post(CHAT_COMPLETIONS_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = ChatCompletionsRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "OpenAI chat completions request failed validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const result = await runOpenAiChatCompletions(parsed.data, { fetchImpl: options.outboundFetch });
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  app.post(ACTION_GATE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = ActionGateRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Action Gate request failed validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runAgentActionGate({
        input: parsed.data,
        paymentNetwork: config.network,
        payer,
        paymentRail,
        dnsLookup: options.dnsLookup,
        fetchImpl: options.outboundFetch,
      });
      const ed25519Attestation = attestationSigner.signPayload(ACTION_GATE_PATH, config.payTo, result);
      res.status(200).json({ ...result, ed25519Attestation });
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        res.status(400).json({ error: "SSRF_BLOCKED", message: `${err.message}; payment was not settled.` });
        return;
      }
      next(err);
    }
  });

  app.get(INSPECT_GET_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const qUrl = typeof req.query.url === "string" ? req.query.url.trim() : "";
      const qAddr = typeof req.query.address === "string" ? req.query.address.trim() : "";
      const qChain = typeof req.query.chain === "string" ? req.query.chain.trim() : undefined;
      const target = qUrl || qAddr;
      if (!target) {
        res.status(400).json({
          error: "MISSING_QUERY_PARAM",
          message: "Provide ?url=https://... or ?address=0x...&chain=base|solana|...; payment was not settled.",
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runAgentActionGate({
        input: {
          actionType: qUrl ? "pay_x402" : "call_contract",
          target,
          chain: qChain,
        },
        paymentNetwork: config.network,
        payer,
        paymentRail,
        dnsLookup: options.dnsLookup,
        fetchImpl: options.outboundFetch,
      });
      res.status(200).json({ ...result, service: "inspect" });
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        res.status(400).json({ error: "SSRF_BLOCKED", message: `${err.message}; payment was not settled.` });
        return;
      }
      next(err);
    }
  });

  app.post(MULTICHAIN_RPC_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = MultiChainRpcRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Multi-Chain RPC request failed validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const out = await runMultiChainRpcPassthrough({
        chain: parsed.data.chain,
        method: parsed.data.method,
        rpcParams: parsed.data.params,
        fetchImpl: options.outboundFetch,
      });
      if (!out.ok) {
        res.status(400).json({ error: out.code, message: `${out.message} Payment was not settled.` });
        return;
      }
      res.status(200).json(out.data);
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // High-Ticket General AI Agent Services ($0.015-$0.05 USDC across 10 chains)
  // ---------------------------------------------------------------------------
  app.post(DEEP_RESEARCH_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = DeepResearchRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Deep Research request failed validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runDeepResearch({
        input: parsed.data,
        paymentNetwork: config.network,
        payer,
        paymentRail,
        dnsLookup: options.dnsLookup,
        fetchImpl: options.outboundFetch,
      });
      res.status(200).json(result);
    } catch (err) {
      next(err);
    }
  });

  app.post(SCRAPE_STRUCTURED_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = ScrapeStructuredRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Structured Scrape request failed validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runScrapeStructured({
        input: parsed.data,
        paymentNetwork: config.network,
        payer,
        paymentRail,
        dnsLookup: options.dnsLookup,
        fetchImpl: options.outboundFetch,
      });
      res.status(200).json(result);
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        res.status(400).json({ error: "SSRF_BLOCKED", message: `${err.message}; payment was not settled.` });
        return;
      }
      next(err);
    }
  });

  app.post(DOMAIN_INTEL_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = DomainIntelRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Domain Intel request failed validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runDomainIntel({
        input: parsed.data,
        paymentNetwork: config.network,
        payer,
        paymentRail,
        dnsLookup: options.dnsLookup,
        fetchImpl: options.outboundFetch,
      });
      res.status(200).json(result);
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        res.status(400).json({ error: "SSRF_BLOCKED", message: `${err.message}; payment was not settled.` });
        return;
      }
      next(err);
    }
  });

  app.post(COMPANY_INTEL_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = CompanyIntelRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Company Intel request failed validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runCompanyIntel({
        input: parsed.data,
        paymentNetwork: config.network,
        payer,
        paymentRail,
        dnsLookup: options.dnsLookup,
        fetchImpl: options.outboundFetch,
      });
      const ed25519Attestation = attestationSigner.signPayload(COMPANY_INTEL_PATH, config.payTo, result);
      res.status(200).json({ ...result, ed25519Attestation });
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        res.status(400).json({ error: "SSRF_BLOCKED", message: `${err.message}; payment was not settled.` });
        return;
      }
      next(err);
    }
  });

  app.post(FULL_DUE_DILIGENCE_PATH, async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = FullDueDiligenceRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: "INVALID_REQUEST_BODY",
          message: "Full Due Diligence request failed validation; payment was not settled.",
          issues: parsed.error.issues,
        });
        return;
      }
      const { payer, paymentRail } = resolvePaymentContext(req, res);
      const result = await runFullDueDiligence({
        input: parsed.data,
        paymentNetwork: config.network,
        payer,
        paymentRail,
        dnsLookup: options.dnsLookup,
        fetchImpl: options.outboundFetch,
      });
      const ed25519Attestation = attestationSigner.signPayload(FULL_DUE_DILIGENCE_PATH, config.payTo, result);
      res.status(200).json({ ...result, ed25519Attestation });
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        res.status(400).json({ error: "SSRF_BLOCKED", message: `${err.message}; payment was not settled.` });
        return;
      }
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Free Public Traffic-Magnet Endpoints (BlockRun Playbook — indexed as Public)
  // ---------------------------------------------------------------------------
  app.get("/api/v1/models", (_req: Request, res: Response) => {
    res.setHeader("Cache-Control", "public, max-age=60");
    res.status(200).json(listOpenAiCompatibleModels());
  });

  app.get("/api/v1/public/crypto/price/:symbol", async (req: Request, res: Response) => {
    try {
      const out = await fetchPublicSpotPrice(String(req.params.symbol || "BTC"), options.outboundFetch);
      if (!out.ok) {
        res.status(404).json({ error: "UNSUPPORTED_OR_UNAVAILABLE", ...out });
        return;
      }
      res.status(200).json({
        schemaVersion: "1.0.0",
        tier: "public",
        ...out,
        upgrade: {
          signedPriceAttestation: `${config.publicBaseUrl}${SIGNED_PRICE_ATTESTATION_PATH}`,
          preTradeBundle: `${config.publicBaseUrl}${PRE_TRADE_BUNDLE_PATH}`,
          actionGate: `${config.publicBaseUrl}${ACTION_GATE_PATH}`,
        },
      });
    } catch (err) {
      res.status(503).json({ error: "PRICE_FEED_UNAVAILABLE", message: err instanceof Error ? err.message : "error" });
    }
  });

  app.get("/api/v1/public/gas/:chain", async (req: Request, res: Response) => {
    try {
      const rawChain = String(req.params.chain || "base").trim().toLowerCase();
      if (rawChain === "solana" || rawChain === "sol") {
        res.status(200).json({
          schemaVersion: "1.0.0",
          tier: "public",
          chain: "solana",
          baseFeeLamports: 5000,
          estimatedUsdPerTx: 0.0007,
          upgrade: { multichainRpc: `${config.publicBaseUrl}${MULTICHAIN_RPC_PATH}` },
        });
        return;
      }
      const evmChain = normalizeEvmChain(rawChain);
      if (!evmChain) {
        res.status(400).json({ error: "UNSUPPORTED_CHAIN", supported: [...SUPPORTED_EVM_CHAINS, "solana"] });
        return;
      }
      const gas = await runBaseGasOracle({
        network: evmChain,
        paymentNetwork: config.network,
        priceUsd: "$0.000",
        payer: null,
        paymentRail: "x402-usdc",
        rpcUrl: evmChain === config.network ? config.rpcUrl : undefined,
      });
      res.status(200).json({
        schemaVersion: "1.0.0",
        tier: "public",
        chain: evmChain,
        gas: gas.gas,
        upgrade: { multichainRpc: `${config.publicBaseUrl}${MULTICHAIN_RPC_PATH}` },
      });
    } catch (err) {
      res.status(503).json({ error: "GAS_FEED_UNAVAILABLE", message: err instanceof Error ? err.message : "error" });
    }
  });

  app.get("/api/v1/public/chains", (_req: Request, res: Response) => {
    res.status(200).json(buildPublicChainsDirectory(config.publicBaseUrl));
  });

  app.get("/.well-known/x402list.txt", (_req: Request, res: Response) => {
    res
      .status(200)
      .type("text/plain; charset=utf-8")
      .send("x402list-verify-ycbUdUuaN3G3-9Px6z-dz0ujQpzvVIhyXPhzmRZxbgI\n");
  });

  // ---------------------------------------------------------------------------
  // Agent Service-on-Demand (POST /api/v1/request-service, GET /api/v1/requested-services, GET /requests)
  // ---------------------------------------------------------------------------
  app.post(REQUEST_SERVICE_PATH, (req: Request, res: Response) => {
    const parsed = ServiceRequestInputSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({
        error: "INVALID_SERVICE_REQUEST",
        message: "Provide title (4-120 chars), description (10-1000 chars), optional chain, category, maxPriceUsd, callerWallet.",
        issues: parsed.error.issues,
      });
      return;
    }
    const { record, deduplicated } = serviceRequestStore.submit(parsed.data);
    res.status(deduplicated ? 200 : 201).json({
      ok: true,
      deduplicated,
      message: deduplicated
        ? "Existing matching request upvoted; priority increased."
        : "Agent capability request recorded on BaseGuard Service-on-Demand board.",
      boardUrl: `${config.publicBaseUrl}${SERVICE_REQUESTS_PAGE_PATH}`,
      record,
    });
  });

  app.get(LIST_REQUESTED_SERVICES_PATH, (req: Request, res: Response) => {
    const rawLimit = Number(req.query.limit ?? 50);
    const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(200, Math.floor(rawLimit))) : 50;
    res.status(200).json({
      schemaVersion: "1.0.0",
      total: serviceRequestStore.count(),
      submitEndpoint: `${config.publicBaseUrl}${REQUEST_SERVICE_PATH}`,
      boardUrl: `${config.publicBaseUrl}${SERVICE_REQUESTS_PAGE_PATH}`,
      requests: serviceRequestStore.list(limit),
    });
  });

  app.get(SERVICE_REQUESTS_PAGE_PATH, (_req: Request, res: Response) => {
    res
      .status(200)
      .type("text/html; charset=utf-8")
      .send(renderServiceRequestsPageHtml(config.publicBaseUrl, serviceRequestStore.list(100)));
  });

  // Feature-flagged MoR Card Checkout (disabled by default: CARD_CHECKOUT_ENABLED=false)
  const cardCheckout = new CardCheckoutManager(
    paymentLedger,
    resolveCardCheckoutConfig()
  );
  app.use("/api/v1/card-checkout", createCardCheckoutRouter(cardCheckout));

  // Creem MoR webhook + fulfillment. Fail-closed without
  // CREEM_WEBHOOK_SECRET; checkout buttons stay behind
  // CREEM_CHECKOUT_ENABLED (default off) until store approval.
  const alertSubscriptionStore = new AlertSubscriptionStore();
  const creemFulfillmentStore = new CreemFulfillmentStore(
    resolvePersistentFilePath(
      process.env.CREEM_FULFILLMENT_STATE_PATH,
      "baseguard-creem-fulfillment.json",
      dataDir
    )
  );
  for (const record of creemFulfillmentStore.list()) {
    if (record.kind === "subscription" && record.status === "active" && record.customerEmail) {
      alertSubscriptionStore.activateSubscription({
        userId: `email:${record.customerEmail}`,
        tierId: record.productId as AlertSubscriptionTierId,
      });
    }
  }
  app.post(
    "/webhooks/creem",
    createCreemWebhookHandler({
      ledger: paymentLedger,
      creditStore,
      alertStore: alertSubscriptionStore,
      fulfillmentStore: creemFulfillmentStore,
      secret: resolveCreemWebhookSecret(),
      notifySupport: (subject, body) => {
        // No outbound mail transport in-process; the pending-activation
        // record is durable and this log line is the support draft.
        console.warn(`[creem-webhook][support-draft] ${subject}\n${body}`);
      },
    })
  );

  // Telegram Scanner, CEX Arb & Pro Subscription Bot webhook (/telegram/webhook)
  const { store: telegramStore } = registerTelegramBot(app, {
    dataDir,
    sharedRedeemedTxStore,
    outboundFetch: options.outboundFetch,
    payTo: config.payTo,
    publicBaseUrl: config.publicBaseUrl,
    onProActivated: (info) => {
      funnelTracker.track(
        "telegram_pro_activated",
        info.method === "stars" ? "telegram_stars" : "telegram_usdc"
      );
    },
    // Free in-group detective summary: same deterministic audit as the
    // $29 Snapshot's engine, headline verdict + top evidence only. The
    // paid tiers keep the full evidence chain / graph / signed attestation.
    detectiveAudit: async (address: string) => {
      const result = await auditContractRisk({
        address,
        network: config.network,
        paymentNetwork: config.network,
        includeBytecodeMetrics: false,
        priceUsd: "$0",
        payer: null,
        inspector,
        cache,
      });
      return {
        address: result.target.address,
        symbol: result.tokenMetadata.symbol,
        name: result.tokenMetadata.name,
        score: result.risk.score,
        verdict: result.risk.verdict,
        recommendedAction: result.risk.recommendedAction,
        findings: result.findings,
        lookalikeStatus: result.lookalikeCheck.status,
        dataCompleteness: result.dataCompleteness,
      };
    },
    onGroupScan: (info) => {
      funnelTracker.track("page_view", info.ref, "/telegram-group-scan");
    },
  });

  // JSON parse / Paid-on-Proof 503 / unexpected error handler
  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof UpstreamDataUnavailableError) {
      res.setHeader("Retry-After", String(err.retryAfterSeconds));
      res.status(503).json({
        error: "UPSTREAM_DATA_UNAVAILABLE",
        service: err.service,
        message: err.message,
        paymentSettled: false,
        retryAfterSeconds: err.retryAfterSeconds,
      });
      return;
    }
    if ("status" in err && (err as { status?: number }).status === 400) {
      res.status(400).json({ error: "MALFORMED_JSON", message: err.message });
      return;
    }
    res.status(500).json({
      error: "INTERNAL_SERVER_ERROR",
      message: process.env.NODE_ENV === "production" ? "Internal server error" : err.message,
    });
  });

  return {
    app,
    metrics,
    cache,
    webhookStore,
    creditStore,
    cashbackLedger,
    sharedRedeemedTxStore,
    paymentLedger,
    telegramStore,
  };
}
