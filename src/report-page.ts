import { renderCreemCheckoutButtonsHtml, isCreemCheckoutEnabled } from "./card-checkout.js";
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

export function renderReportHtml(config: { payTo: string; publicBaseUrl: string; network?: string }): string {
  const cardButtons = renderCreemCheckoutButtonsHtml(["signed_report_79"]);
  const cardNote = isCreemCheckoutEnabled()
    ? "Pay by card below, or pay in USDC on Base with your wallet."
    : "Card checkout is not open yet; pay in USDC on Base with your wallet.";
  const bodyHtml = `
    <section class="hero">
      <span class="tag tag-gold">Token Risk Report</span>
      <h1>Check any Base token contract <em>before you trust it</em></h1>
      <p class="lead">Start with the free preview, then get the full report. Informational security data only — no custody, no trade execution, no profit guarantee, no personalized investment advice.</p>
      <div class="trust-badges">
        <span class="trust-badge"><b>Free</b> preview</span>
        <span class="trust-badge"><b>USDC</b> on Base</span>
        <span class="trust-badge"><b>Ed25519</b> signed report</span>
        <span class="trust-badge"><b>Instant</b> delivery</span>
      </div>
    </section>
    <section class="card card-featured">
      <span class="cat-tag">Free preview</span>
      <h3>Headline risk check</h3>
      <p class="muted">Enter a Base token contract address to see the headline findings at no cost.</p>
      <div class="scanner">
        <input type="text" id="addr" placeholder="Token contract address 0x..." autocomplete="off" inputmode="text" spellcheck="false">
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
    <p class="muted">${cardNote} Payment goes to <code>${config.payTo}</code> on Base. After paying, your wallet signs a short message binding the payment to your report; the report is delivered in this page.</p>
    <pre id="out" hidden></pre>
    <style>
      @media (max-width: 640px) {
        .scanner { flex-direction: column; }
        .scanner input[type="text"], .scanner button, .card button { width: 100%; min-width: 0; }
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
    jsonLd: [],
    bodyHtml: bodyHtml + `
<script>
const PAY_TO=${JSON.stringify(config.payTo)},USDC=${JSON.stringify(USDC_BASE)};
const $=id=>document.getElementById(id);
function show(el,obj){el.hidden=false;el.textContent=typeof obj==="string"?obj:JSON.stringify(obj,null,2)}
$("previewBtn").onclick=async()=>{const a=$("addr").value.trim();show($("previewOut"),"Running preview...");
 try{const r=await fetch("/api/v1/report/preview",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({address:a})});
 show($("previewOut"),await r.json())}catch(e){show($("previewOut"),String(e))}};
function transferData(to,amountMicro){const sel="a9059cbb";const t=to.toLowerCase().replace("0x","").padStart(64,"0");const v=BigInt(amountMicro).toString(16).padStart(64,"0");return "0x"+sel+t+v}
async function pay(tier,price){
 const a=$("addr").value.trim();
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
  const r=await fetch("/api/v1/report/purchase",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({tier,address:a,txHash,signature})});
  const data=await r.json();show($("out"),data);
  if(r.ok){const blob=new Blob([JSON.stringify(data,null,2)],{type:"application/json"});const l=document.createElement("a");l.href=URL.createObjectURL(blob);l.download="baseguard-report-"+tier+".json";l.textContent="Download report JSON";$("out").after(l)}
 }catch(e){show($("out"),"Payment not completed: "+(e&&e.message?e.message:String(e))+"\\nIf USDC was sent, email support@baseguard.xyz with the tx hash.")}
}
document.querySelectorAll("[data-tier]").forEach(b=>b.onclick=()=>pay(b.dataset.tier,b.dataset.tier==="signed"?79:29));
</script>`
  });
}
