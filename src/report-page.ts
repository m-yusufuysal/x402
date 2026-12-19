import { renderCreemCheckoutButtonsHtml, isCreemCheckoutEnabled } from "./card-checkout.js";
import { EVM_CHAIN_CONFIGS, SUPPORTED_EVM_MAINNETS } from "./evm-chains.js";
import { renderShell } from "./web.js";

export const REPORT_TIERS = {
  snapshot: { id: "snapshot", label: "Snapshot", priceUsd: 29, amountMicroUsd: 29_000_000 },
  signed: { id: "signed", label: "Signed Report", priceUsd: 79, amountMicroUsd: 79_000_000 },
} as const;
export type ReportTierId = keyof typeof REPORT_TIERS;

export function reportSignMessage(tier: ReportTierId, address: string, txHash: string): string {
  return `BaseGuard Report ${tier} ${address.toLowerCase()}: ${txHash.toLowerCase()}`;
}

const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

function escapeAttr(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
}

export function renderReportHtml(config: {
  payTo: string;
  publicBaseUrl: string;
  network?: string;
  /** Prefilled token address (e.g. from a Telegram group scan link). */
  address?: string;
  /** Partner attribution code (?ref=tg_...), carried into preview/purchase. */
  ref?: string;
}): string {
  const prefillAddress =
    config.address && /^0x[a-fA-F0-9]{40}$/.test(config.address.trim())
      ? config.address.trim()
      : "";
  const refCode = (config.ref || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "")
    .slice(0, 48);
  const cardButtons = renderCreemCheckoutButtonsHtml(["signed_report_79"]);
  const cardNote = isCreemCheckoutEnabled()
    ? "Pay by card below, or pay in USDC on Base with your wallet."
    : "Card checkout is not open yet; pay in USDC on Base with your wallet.";
  const chainOptionsHtml = SUPPORTED_EVM_MAINNETS.map((chain) => {
    const label = EVM_CHAIN_CONFIGS[chain].displayName;
    const selected = chain === "base" ? " selected" : "";
    return `<option value="${chain}"${selected}>${label}</option>`;
  }).join("");
  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">Token Risk Report</span>
      <h1>Check any EVM token contract <em>before you trust it</em></h1>
      <p class="lead">Start with the free preview, then get the full report. Informational security data only — no custody, no trade execution, no profit guarantee, no personalized investment advice.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>Free</b> preview</span>
        <span class="trust-badge"><b>9 EVM</b> mainnets</span>
        <span class="trust-badge"><b>USDC</b> on Base</span>
        <span class="trust-badge"><b>Ed25519</b> signed report</span>
        <span class="trust-badge"><b>Instant</b> delivery</span>
      </div>
    </section>
    <section class="card card-featured">
      <span class="cat-tag">Free preview</span>
      <h3>Headline risk check</h3>
      <p class="muted">Select a target EVM chain and enter a token contract address to see the headline findings at no cost.</p>
      <div class="scanner">
        <label class="sr-only" for="chain">Target Chain</label>
        <select id="chain" aria-label="Target Chain">${chainOptionsHtml}</select>
        <input type="text" id="addr" value="${escapeAttr(prefillAddress)}" placeholder="Token contract address 0x..." autocomplete="off" inputmode="text" spellcheck="false">
        <button id="previewBtn">Run free preview</button>
      </div>
      <pre id="previewOut" hidden></pre>
    </section>
    <div class="grid">
      <section class="card">
        <span class="cat-tag">Snapshot</span>
        <div class="price">$29 <small>USDC</small></div>
        <h3>Full token-risk audit</h3>
        <p class="muted">Risk score, verdict, evidence-linked findings, canonical-token lookalike check and a plain-English detective narrative, delivered instantly as JSON.</p>
        <button data-tier="snapshot">Pay $29 in USDC</button>
      </section>
      <section class="card card-featured">
        <span class="cat-tag">Signed Report</span>
        <div class="price">$79 <small>USDC</small></div>
        <h3>Deep honeypot audit + attestation</h3>
        <p class="muted">Deep audit with authority flags, LP-lock scoring, bounded holder/deployer ownership graph, evidence chain and AI detective narration (every claim cites evidence; score stays rule-based), plus Ed25519-signed, timestamped attestation you can share and verify. Delivered instantly as JSON.</p>
        <button data-tier="signed">Pay $79 in USDC</button>
        ${cardButtons}
      </section>
    </div>

    <section class="card">
      <span class="cat-tag">One price ladder</span>
      <h3>Lite $0 → Snapshot $29 → Signed Report $79 → Due Diligence $249</h3>
      <p class="muted">Free lite preview for a headline verdict. $29 Snapshot for the full audit. <b>$79 Signed Report</b> is the shareable, Ed25519-signed deep audit. $249 Due Diligence adds cross-checks for buyers and partners (see <a href="/verified">/verified</a>). Partner API: $199/mo or 30–50% revenue share (<a href="/partners">/partners</a>).</p>
      <p class="muted">Pay from a mobile wallet: <a id="deeplink29" href="#">Pay $29 (wallet deeplink)</a> · <a id="deeplink79" href="#">Pay $79 (wallet deeplink)</a> · <button id="copyPay" type="button">Copy payment address</button></p>
      <p class="muted"><img id="payQr" alt="USDC payment QR (Base, $79 Signed Report)" width="180" height="180" loading="lazy"></p>
    </section>
    <p class="muted">${cardNote} Payment goes to <code>${config.payTo}</code> on Base. After paying, your wallet signs a short message binding the payment to your report; the report is delivered in this page.${refCode ? ` Referred by partner <code>${escapeAttr(refCode)}</code> — your purchase credits their revenue share at no extra cost to you.` : ""} Run a Telegram group? <a href="/partners">Earn 30–50% revenue share</a>. Verify a signed report at <a href="/verify">/verify</a>.</p>
    <p class="muted">Need to pay with USDT, ETH, BNB, POL, or AVAX on another chain? Top up a $1+ prepaid key at <a href="/credits?src=report-multichain">/credits?src=report-multichain</a>.</p>
    <pre id="out" hidden></pre>
    <style>
      .sr-only {
        position: absolute;
        width: 1px;
        height: 1px;
        padding: 0;
        margin: -1px;
        overflow: hidden;
        clip: rect(0, 0, 0, 0);
        white-space: nowrap;
        border: 0;
      }
      .scanner select {
        padding: 12px 34px 12px 14px;
        border-radius: 7px;
        border: 1px solid var(--sbux-green);
        background-color: #020604;
        background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8' viewBox='0 0 12 8'%3E%3Cpath fill='%2300ff9d' d='M1.4 0L6 4.6 10.6 0 12 1.4 6 7.4 0 1.4z'/%3E%3C/svg%3E");
        background-repeat: no-repeat;
        background-position: right 12px center;
        color: var(--matrix-glow);
        font-family: var(--font-mono);
        font-size: 0.86rem;
        appearance: none;
        -webkit-appearance: none;
        cursor: pointer;
        min-width: 175px;
      }
      .scanner select:focus {
        outline: none;
        border-color: var(--matrix-glow);
        box-shadow: 0 0 0 2px rgba(0, 255, 157, 0.16);
      }
      .scanner select option {
        background: #020604;
        color: var(--oat-cream);
      }
      @media (max-width: 640px) {
        .scanner { flex-direction: column; }
        .scanner select, .scanner input[type="text"], .scanner button, .card button { width: 100%; min-width: 0; }
        .brand-mark, .brand-mark img { width: 56px; height: 56px; }
        .page-wrap { padding: 0 16px 64px; }
      }
      #out, #previewOut { white-space: pre-wrap; word-break: break-word; margin-top: 14px; }
    </style>
`;
  return renderShell({
    title: "Token Risk Report — BaseGuard",
    description: "Free token risk preview, $29 Snapshot and $79 Ed25519-signed token-risk report. Pay in USDC on Base. No custody, no trade execution.",
    canonicalUrl: `${config.publicBaseUrl}/report`,
    baseUrl: config.publicBaseUrl,
    network: config.network ?? "base",
    jsonLd: [{
      "@context": "https://schema.org",
      "@type": "Product",
      name: "BaseGuard Signed Token Risk Report",
      description: "Deep honeypot and token-risk audit with Ed25519-signed attestation, delivered instantly. Free preview, $29 Snapshot, $79 Signed Report, $249 Due Diligence.",
      brand: { "@type": "Brand", name: "BaseGuard" },
      offers: [
        { "@type": "Offer", name: "Snapshot", priceCurrency: "USD", price: "29", availability: "https://schema.org/InStock", url: `${config.publicBaseUrl}/report` },
        { "@type": "Offer", name: "Signed Report", priceCurrency: "USD", price: "79", availability: "https://schema.org/InStock", url: `${config.publicBaseUrl}/report` },
        { "@type": "Offer", name: "Due Diligence", priceCurrency: "USD", price: "249", availability: "https://schema.org/InStock", url: `${config.publicBaseUrl}/verified` },
      ],
    }],
    bodyHtml: bodyHtml + `
<script>
const PAY_TO=${JSON.stringify(config.payTo)},USDC=${JSON.stringify(USDC_BASE)},REF=${JSON.stringify(refCode)};
const $=id=>document.getElementById(id);
function beacon(event){try{fetch("/api/v1/funnel/event",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({event,src:REF||undefined}),keepalive:true})}catch(e){}}
function eip681(price){return "ethereum:"+USDC+"@8453/transfer?address="+PAY_TO+"&uint256="+(price*1000000)}
$("deeplink29").href=eip681(29);$("deeplink79").href=eip681(79);
$("payQr").src="https://api.qrserver.com/v1/create-qr-code/?size=180x180&data="+encodeURIComponent(eip681(79));
$("copyPay").onclick=async()=>{try{await navigator.clipboard.writeText(PAY_TO);$("copyPay").textContent="Copied: "+PAY_TO}catch(e){$("copyPay").textContent=PAY_TO}};
const tierParam=new URLSearchParams(location.search).get("tier");
if(tierParam==="signed"||tierParam==="snapshot"){const b=document.querySelector('[data-tier="'+tierParam+'"]');if(b){b.scrollIntoView({behavior:"smooth",block:"center"});b.focus()}}
function selectedChain(){const el=$("chain");return el&&el.value?el.value:"base"}
function show(el,obj){el.hidden=false;el.textContent=typeof obj==="string"?obj:JSON.stringify(obj,null,2)}
$("previewBtn").onclick=async()=>{beacon("report_preview");const a=$("addr").value.trim(),chain=selectedChain();show($("previewOut"),"Running preview...");
 try{const r=await fetch("/api/v1/report/preview",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({address:a,chain,ref:REF||undefined})});
 show($("previewOut"),await r.json())}catch(e){show($("previewOut"),String(e))}};
function transferData(to,amountMicro){const sel="a9059cbb";const t=to.toLowerCase().replace("0x","").padStart(64,"0");const v=BigInt(amountMicro).toString(16).padStart(64,"0");return "0x"+sel+t+v}
async function pay(tier,price){beacon("report_checkout_start");
 const a=$("addr").value.trim(),chain=selectedChain();
 if(!/^0x[a-fA-F0-9]{40}$/.test(a)){show($("out"),"Enter the token contract address first (free preview box).");return}
 if(!window.ethereum){show($("out"),"No wallet found. Install MetaMask or another EVM wallet, or email support@baseguard.xyz.");return}
 try{
  const accounts=await window.ethereum.request({method:"eth_requestAccounts"});
  const from=accounts[0];
  try{await window.ethereum.request({method:"wallet_switchEthereumChain",params:[{chainId:"0x2105"}]})}catch(e){}
  show($("out"),"Confirm the USDC payment in your wallet...");
  const txHash=await window.ethereum.request({method:"eth_sendTransaction",params:[{from,to:USDC,data:transferData(PAY_TO,price*1000000)}]});
  show($("out"),"Payment sent: "+txHash+"\\nWaiting for confirmation...");
  for(let i=0;i<60;i++){const rc=await window.ethereum.request({method:"eth_getTransactionReceipt",params:[txHash]});if(rc)break;await new Promise(r=>setTimeout(r,3000))}
  const message="BaseGuard Report "+tier+" "+a.toLowerCase()+": "+txHash.toLowerCase();
  const signature=await window.ethereum.request({method:"personal_sign",params:[message,from]});
  show($("out"),"Payment confirmed. Generating your report...");
  const r=await fetch("/api/v1/report/purchase",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({tier,address:a,chain,txHash,signature,ref:REF||undefined})});
  const data=await r.json();show($("out"),data);
  if(r.ok){const blob=new Blob([JSON.stringify(data,null,2)],{type:"application/json"});const l=document.createElement("a");l.href=URL.createObjectURL(blob);l.download="baseguard-report-"+tier+".json";l.textContent="Download report JSON";$("out").after(l)}
 }catch(e){show($("out"),"Payment not completed: "+(e&&e.message?e.message:String(e))+"\\nIf USDC was sent, email support@baseguard.xyz with the tx hash.")}
}
document.querySelectorAll("[data-tier]").forEach(b=>b.onclick=()=>pay(b.dataset.tier,b.dataset.tier==="signed"?79:29));
</script>`
  });
}
